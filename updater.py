"""halyava_vpn: автовыбор по самым быстрым серверам + по одной записи на каждый из них, LTE внизу."""
import base64
import hashlib
import json
import os
import re
import shutil
import socket
import time
from concurrent.futures import ThreadPoolExecutor
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from itertools import zip_longest
from pathlib import Path

ROOT = Path(__file__).parent
CFG = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
OUT = ROOT / "output"
SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")
FLAG_RE = re.compile(r"[\U0001F1E6-\U0001F1FF]{2}")
TEST_URL = "http://www.gstatic.com/generate_204"
INTERVAL = 300  # сек, как часто Happ перепроверяет задержку
AUTO_MAX = CFG.get("max_per_group", 100)


def b64decode(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "ignore")

def xray_links(data) -> list[str]:
    """Подписка в виде JSON-массива конфигов Xray -> обычные ссылки (имя из remarks)."""
    if isinstance(data, dict):
        data = [data]
    q = urllib.parse.quote
    links = []
    for cfg in data:
        name = q(str(cfg.get("remarks", "")))
        for ob in cfg.get("outbounds", []):
            proto = ob.get("protocol")
            st = ob.get("streamSettings", {}) or {}
            net = {"raw": "tcp"}.get(st.get("network", "tcp"), st.get("network", "tcp"))
            sec = st.get("security", "none")
            par = {}
            try:
                if proto == "vless":
                    v = ob["settings"]["vnext"][0]
                    u = v["users"][0]
                    host, port, cred = v["address"], v["port"], u["id"]
                    par["encryption"] = u.get("encryption", "none")
                    if u.get("flow"):
                        par["flow"] = u["flow"]
                elif proto == "trojan":
                    v = ob["settings"]["servers"][0]
                    host, port, cred = v["address"], v["port"], v["password"]
                elif proto == "shadowsocks":
                    v = ob["settings"]["servers"][0]
                    raw = base64.b64encode(f'{v["method"]}:{v["password"]}'.encode()).decode()
                    links.append(f'ss://{raw}@{v["address"]}:{v["port"]}#{name}')
                    continue
                elif proto == "hysteria":
                    v = ob["settings"]
                    t = st.get("tlsSettings", {})
                    auth = st.get("hysteriaSettings", {}).get("auth", "")
                    par = {"sni": t.get("serverName", ""), "alpn": ",".join(t.get("alpn", ["h3"]))}
                    for m in st.get("hysteriaSettings", {}).get("udpmask", []):
                        if m.get("type") == "salamander":
                            par["obfs"] = "salamander"
                            par["obfs-password"] = m.get("settings", {}).get("password", "")
                    qs = urllib.parse.urlencode({k: x for k, x in par.items() if x})
                    links.append(f'hysteria2://{q(auth, safe="")}@{v["address"]}:{v["port"]}?{qs}#{name}')
                    continue
                else:
                    continue
            except (KeyError, IndexError, TypeError):
                continue
            par["type"] = net
            par["security"] = sec
            if sec == "tls":
                t = st.get("tlsSettings", {})
                par.update(sni=t.get("serverName", ""), fp=t.get("fingerprint", ""),
                           alpn=",".join(a.strip() for a in t.get("alpn", [])))
            elif sec == "reality":
                r = st.get("realitySettings", {})
                par.update(sni=r.get("serverName", ""), fp=r.get("fingerprint", ""),
                           pbk=r.get("publicKey", ""), sid=r.get("shortId", ""), spx=r.get("spiderX", ""))
            if net == "ws":
                w = st.get("wsSettings", {})
                par.update(path=w.get("path", "/"), host=(w.get("headers") or {}).get("Host", ""))
            elif net == "grpc":
                par["serviceName"] = st.get("grpcSettings", {}).get("serviceName", "")
            elif net == "xhttp":
                x = st.get("xhttpSettings", {})
                par.update(path=x.get("path", "/"), host=x.get("host", ""), mode=x.get("mode", ""))
                if x.get("extra"):
                    par["extra"] = json.dumps(x["extra"], separators=(",", ":"))
            qs = urllib.parse.urlencode({k: x for k, x in par.items() if x != ""})
            links.append(f"{proto}://{q(str(cred), safe='')}@{host}:{port}?{qs}#{name}")
    return links

def fetch(url: str) -> list[str]:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        text = r.read().decode("utf-8", "ignore").strip()
    if text[:1] in "[{":  # подписка в виде JSON-конфигов Xray
        try:
            return xray_links(json.loads(text))
        except Exception:
            return []
    if "://" not in text:  # подписка в base64
        text = b64decode(text)
    return [l.strip() for l in text.splitlines() if l.strip().startswith(SCHEMES)]

def get_name(link: str) -> str:
    if link.startswith("vmess://"):
        try:
            return json.loads(b64decode(link[8:])).get("ps", "")
        except Exception:
            return ""
    return urllib.parse.unquote(link.partition("#")[2])

def dedupe_key(link: str) -> str:
    if link.startswith("vmess://"):
        try:
            d = json.loads(b64decode(link[8:]))
            return f"vmess|{d.get('add')}|{d.get('port')}|{d.get('id')}"
        except Exception:
            pass
    return link.partition("#")[0]

def to_xray(link: str, tag: str):
    """vless:// и trojan:// -> outbound для Xray. Остальное пропускаем."""
    scheme = link.split("://", 1)[0]
    if scheme not in ("vless", "trojan", "hysteria2", "hy2"):
        return None
    u = urllib.parse.urlparse(link)
    q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    if not (u.hostname and u.port and u.username):
        return None
    if scheme in ("hysteria2", "hy2"):
        hs = {"version": 2, "auth": urllib.parse.unquote(u.username)}
        if q.get("obfs") == "salamander":
            hs["udpmask"] = [{"type": "salamander", "settings": {"password": q.get("obfs-password", "")}}]
        return {"tag": tag, "protocol": "hysteria",
                "settings": {"address": u.hostname, "port": u.port, "version": 2},
                "streamSettings": {"network": "hysteria", "security": "tls", "hysteriaSettings": hs,
                                   "tlsSettings": {"serverName": q.get("sni", u.hostname),
                                                   "alpn": q.get("alpn", "h3").split(",")}}}
    net = q.get("type", "tcp")
    if net not in ("tcp", "ws", "grpc", "xhttp"):
        return None
    secret = urllib.parse.unquote(u.username)
    if scheme == "vless":
        user = {"id": secret, "encryption": q.get("encryption", "none")}
        if q.get("flow"):
            user["flow"] = q["flow"]
        settings = {"vnext": [{"address": u.hostname, "port": u.port, "users": [user]}]}
    else:
        settings = {"servers": [{"address": u.hostname, "port": u.port, "password": secret}]}
    sec = q.get("security", "tls" if scheme == "trojan" else "none")
    ss = {"network": net, "security": sec if sec in ("tls", "reality") else "none"}
    if sec == "tls":
        ss["tlsSettings"] = {"serverName": q.get("sni", u.hostname),
                             "fingerprint": q.get("fp", "chrome")}
        if q.get("alpn"):
            ss["tlsSettings"]["alpn"] = q["alpn"].split(",")
    elif sec == "reality":
        ss["realitySettings"] = {"serverName": q.get("sni", ""), "fingerprint": q.get("fp", "chrome"),
                                 "publicKey": q.get("pbk", ""), "shortId": q.get("sid", ""),
                                 "spiderX": urllib.parse.unquote(q.get("spx", ""))}
    if net == "ws":
        ss["wsSettings"] = {"path": urllib.parse.unquote(q.get("path", "/")),
                            "headers": {"Host": q.get("host", "")}}
    elif net == "grpc":
        ss["grpcSettings"] = {"serviceName": q.get("serviceName", "")}
    elif net == "xhttp":
        xs = {"path": urllib.parse.unquote(q.get("path", "/")), "host": q.get("host", "")}
        if q.get("mode"):
            xs["mode"] = q["mode"]
        if q.get("extra"):
            try:
                xs["extra"] = json.loads(q["extra"])
            except ValueError:
                pass
        ss["xhttpSettings"] = xs
    return {"tag": tag, "protocol": scheme, "settings": settings, "streamSettings": ss}

def _auto_config(title: str, items: list) -> dict:
    """items: [(name, outbound)] -> готовый конфиг Happ/Xray: балансировщик leastPing,
    российские сайты напрямую (как в ручной подписке), DNS и fakedns."""
    obs = [dict(o, tag=f"srv-{i + 1:02d} {n}") for i, (n, o) in enumerate(items)]
    direct = CFG.get("direct_domains", [])
    ru_dns = ["geosite:private", "geosite:category-ru"] + direct
    rules = [
        {"type": "field", "ip": ["94.140.14.14"], "port": "443", "balancerTag": "auto"},
        {"type": "field", "ip": ["77.88.8.8"], "port": "443", "outboundTag": "direct"},
        {"type": "field", "domain": ["geosite:telegram"], "balancerTag": "auto"},
        {"type": "field", "protocol": ["bittorrent"], "outboundTag": "direct"},
        {"type": "field", "domain": ru_dns, "outboundTag": "direct"},
        {"type": "field", "ip": ["geoip:private", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                 "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255"],
         "outboundTag": "direct"},
        {"type": "field", "network": "tcp,udp", "balancerTag": "auto"},
    ]
    return {
        "remarks": title,
        "log": {"loglevel": "warning"},
        "dns": {
            "hosts": {"dns.adguard-dns.com": "94.140.14.14", "77.88.8.8": "77.88.8.8",
                      "domain:googleapis.cn": "googleapis.com"},
            "queryStrategy": "UseIP",
            "servers": [
                "https://dns.adguard-dns.com/dns-query",
                {"address": "https://dns.adguard-dns.com/dns-query", "domains": ["geosite:telegram"]},
                {"address": "https://77.88.8.8/dns-query", "domains": ru_dns},
            ],
        },
        "fakedns": [{"ipPool": "198.18.0.0/15", "poolSize": 10000}],
        "inbounds": [{"tag": "socks", "listen": "127.0.0.1", "port": 10808, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True, "userLevel": 8},
                      "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic", "fakedns"]}}],
        "outbounds": obs + [{"tag": "direct", "protocol": "freedom"},
                            {"tag": "block", "protocol": "blackhole"}],
        "observatory": {"subjectSelector": ["srv-"], "probeUrl": TEST_URL,
                        "probeInterval": f"{INTERVAL // 60}m", "enableConcurrency": True},
        "routing": {"domainStrategy": "AsIs",
                    "balancers": [{"tag": "auto", "selector": ["srv-"],
                                   "strategy": {"type": "leastPing"}, "fallbackTag": obs[0]["tag"]}],
                    "rules": rules},
        "policy": {"levels": {"8": {"connIdle": 300, "downlinkOnly": 1, "handshake": 4, "uplinkOnly": 1}},
                   "system": {"statsOutboundUplink": True, "statsOutboundDownlink": True}},
        "stats": {},
    }


def is_lte(name: str) -> bool:
    return any(re.search(p, name, re.IGNORECASE) for p in CFG["lte_patterns"])


_RU_DOMAINS = [d.split(":", 1)[1] for d in CFG["direct_domains"] if d.startswith(("domain:", "full:"))]


def ru_sni(ob: dict) -> bool:
    """Сервер маскируется под российский сайт из белого списка (yandex, vk, rutube и т.д.)."""
    ss = ob.get("streamSettings", {})
    host = (ss.get("realitySettings", {}).get("serverName")
            or ss.get("tlsSettings", {}).get("serverName") or "").lower()
    if not host:
        return False
    return "white" in host or any(host == d or host.endswith("." + d) for d in _RU_DOMAINS)


def country_of(name: str):
    m = FLAG_RE.search(name)
    return "".join(chr(ord(c) - 0x1F1E6 + 65) for c in m.group()) if m else None


def _endpoint(ob: dict):
    st = ob.get("settings", {})
    try:
        if ob["protocol"] == "vless":
            v = st["vnext"][0]
        elif ob["protocol"] == "trojan":
            v = st["servers"][0]
        else:
            return None  # hysteria — это UDP, по TCP не проверить
        return v["address"], int(v["port"])
    except (KeyError, IndexError, ValueError, TypeError):
        return None


def _tcp_ok(ep) -> bool:
    try:
        with socket.create_connection(ep, timeout=3):
            return True
    except OSError:
        return False


def sort_alive(pairs: list):
    """Порядок серверов: ответившие по TCP и маскирующиеся под российский сайт, затем просто ответившие,
    затем hysteria/UDP (не проверить). Не ответившие убираются (drop_dead) или идут в самый конец.
    Первый сервер становится запасным в автовыборе, поэтому он должен быть рабочим."""
    if not CFG.get("check_alive", True) or not pairs:
        return pairs, "проверка TCP отключена"
    eps = [_endpoint(p[1]) for p in pairs]
    uniq = list({e for e in eps if e})
    with ThreadPoolExecutor(64) as ex:
        res = dict(zip(uniq, ex.map(_tcp_ok, uniq)))

    def rank(i):
        if eps[i] is None:
            return 2
        if not res[eps[i]]:
            return 3
        return 0 if ru_sni(pairs[i][1]) else 1

    ranks = [rank(i) for i in range(len(pairs))]
    alive = sum(1 for r in ranks if r < 2)
    dead = sum(1 for r in ranks if r == 3)
    order = sorted(range(len(pairs)), key=lambda i: ranks[i])  # сортировка устойчивая
    note = "мёртвые стоят в конце"
    if CFG.get("drop_dead", True):
        if alive + dead and alive / (alive + dead) >= 0.05:
            order = [i for i in order if ranks[i] != 3]
            note = f"убрано не ответивших: {dead}"
        else:
            note = "проверка не сработала (почти все не ответили), мёртвые не убраны"
    stats = f"по TCP отвечают: {alive}, не отвечают: {dead}; {note}; hysteria/UDP не проверяются"
    return [pairs[i] for i in order], stats


def kind_of(ob: dict) -> str:
    """Тип сервера по транспорту и защите: от него зависит подпись в названии."""
    if ob.get("protocol") == "hysteria":
        return "hysteria"
    ss = ob.get("streamSettings", {})
    net = ss.get("network", "tcp")
    if net in ("grpc", "xhttp", "ws"):
        return net
    return "tcp-reality" if ss.get("security") == "reality" else "tcp-tls"


def label_of(ob: dict) -> tuple:
    """(эмодзи, подпись), например ('⭐', 'Стабильный')."""
    return CFG["labels"].get(kind_of(ob), CFG["labels"]["tcp-reality"])


def _host(ob: dict):
    st = ob.get("settings", {})
    for key in ("vnext", "servers"):
        if st.get(key):
            return st[key][0].get("address")
    return st.get("address")


def _flag(code: str) -> str:
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in code.upper()) if len(code) == 2 else "🌐"


def geolocate(obs: list) -> dict:
    """{id(outbound): (флаг, страна)}: определяем страну по IP сервера через ip-api.com (название на русском)."""
    hosts = {id(o): _host(o) for o in obs}

    def resolve(h):
        try:
            return socket.gethostbyname(h)
        except Exception:
            return None

    uniq = sorted({h for h in hosts.values() if h})
    with ThreadPoolExecutor(16) as ex:
        ips = dict(zip(uniq, ex.map(resolve, uniq)))
    ip_list = sorted({ip for ip in ips.values() if ip})
    info = {}
    for i in range(0, len(ip_list), 100):
        try:
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=status,country,countryCode,query&lang=ru",
                data=json.dumps(ip_list[i:i + 100]).encode(), headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=20) as r:
                for row in json.load(r):
                    if row.get("status") == "success":
                        info[row["query"]] = (_flag(row["countryCode"]), row["country"])
        except Exception as e:
            print("geo:", e)
        time.sleep(4.5)  # лимит ip-api: 15 запросов в минуту
    return {k: info[ips[h]] for k, h in hosts.items() if h and ips.get(h) in info}


def collect():
    """Скачивает источники. Возвращает (pairs, seen, report, keys): pairs = (имя, outbound, источник, LTE),
    keys = {id(outbound): короткий ключ сервера} — по нему ping.json сопоставляется с серверами."""
    pairs, seen, report, keys = [], set(), [], {}
    grouped = "sources_regular" in CFG
    all_src = CFG["sources_regular"] + CFG.get("sources_lte", []) if grouped else CFG["sources"]
    n_reg = len(CFG["sources_regular"]) if grouped else len(all_src)
    for si, url in enumerate(all_src):
        if not url:
            continue
        try:
            links = fetch(url)
            report.append(f"OK   {len(links):5d}  {url}")
            print(report[-1])
        except Exception as e:
            report.append(f"FAIL {url}: {e}")
            print(report[-1])
            continue
        for link in links:
            if link.split("://", 1)[0].lower() in CFG.get("exclude_schemes", []):
                continue  # например Hysteria: не берём
            k = dedupe_key(link)
            if k in seen:
                continue
            seen.add(k)
            try:
                ob = to_xray(link, "srv")
            except Exception:
                ob = None
            if ob and ob.get("protocol") not in CFG.get("exclude_protocols", []):
                nm = get_name(link)
                keys[id(ob)] = hashlib.sha1(k.encode("utf-8", "ignore")).hexdigest()[:16]
                from_lte = (si >= n_reg) if grouped else (is_lte(get_name(link)) or ru_sni(ob))
                pairs.append((nm, ob, si, from_lte))
    return pairs, seen, report, keys


def load_ping_file():
    """Замеры пинга с вашей сети (output/ping.json, его делает local_ping.py). None, если файла нет или он старый."""
    pf = CFG.get("ping_file", {})
    path = OUT / "ping.json"
    if not pf.get("enabled", True) or not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        age = datetime.now(timezone.utc) - datetime.fromisoformat(data["updated"])
        if age.total_seconds() > pf.get("max_age_hours", 72) * 3600:
            return None
        return data["ms"]
    except Exception:
        return None


def main() -> None:
    pairs, seen, report, keys = collect()
    if not pairs:  # всё упало — не затираем старый файл
        print("Нет серверов, выход без изменений")
        return

    pp = CFG.get("proxy_ping", {})
    xray = shutil.which(pp.get("xray", "xray")) if pp.get("enabled") else None
    # LTE / белые списки проверяем отдельно и мёртвыми не считаем: с серверов GitHub их работу не проверить,
    # поэтому они остаются в подписке, просто после ответивших.
    lte_pairs = [p for p in pairs if p[3]]
    rest_pairs = [p for p in pairs if not p[3]]
    file_ms = load_ping_file()
    ctl_note = ""
    if xray and file_ms is None:  # сначала проверяем саму проверку: прямой GET через Xray должен проходить
        from pinger import selftest
        ctl = selftest(xray, pp.get("url", "https://www.gstatic.com/generate_204"), pp.get("timeout", 8))
        if ctl is None:
            ctl_note = "САМОПРОВЕРКА НЕ ПРОШЛА: прямой GET через Xray не работает (Xray, curl или сеть), пинг через прокси пропущен"
            xray = None
        else:
            ctl_note = f"самопроверка прошла: прямой GET через Xray {int(ctl)} мс"
    if file_ms is not None:  # пинг уже замерен с вашей сети (local_ping.py) — как в Happ
        def by_file(lst):
            known = [p for p in lst if file_ms.get(keys[id(p[1])]) is not None]
            known.sort(key=lambda p: file_ms[keys[id(p[1])]])
            drop = CFG.get("drop_dead", True)  # замерено и мёртв — не берём; не замерено — оставляем
            rest = [p for p in lst if keys[id(p[1])] not in file_ms] if drop else \
                   [p for p in lst if file_ms.get(keys[id(p[1])]) is None]
            return known + rest, len(known)
        rest_pairs, n1 = by_file(rest_pairs)
        lte_pairs, n2 = by_file(lte_pairs)
        st_rest = f"пинг с вашей сети (output/ping.json): с замером {n1} из {len(rest_pairs)}"
        st_lte = f"пинг с вашей сети (output/ping.json): с замером {n2} из {len(lte_pairs)}"
    elif xray:  # реальный GET через каждый сервер с GitHub (нужен Xray)
        from pinger import rank_by_ping
        args = (xray, pp.get("url", "https://www.gstatic.com/generate_204"), pp.get("timeout", 8),
                pp.get("batch", 40), pp.get("workers", 20), pp.get("budget_sec", 900))
        drop = CFG.get("drop_dead", True)
        rk = dict(rounds=pp.get("rounds", 5), min_ok=pp.get("min_ok", 3))
        rest_pairs, st_rest = rank_by_ping(rest_pairs, *args, drop, **rk)
        lte_pairs, st_lte = rank_by_ping(lte_pairs, *args, drop, **rk)
    elif not CFG.get("use_ping", False):  # пинг не используем: порядок как в источниках
        st_rest = st_lte = "пинг не используется"
    else:  # запасной вариант: только TCP-проверка порта
        rest_pairs, st_rest = sort_alive(rest_pairs)
        keep = CFG.get("drop_dead", True)
        CFG["drop_dead"] = False
        try:
            lte_pairs, st_lte = sort_alive(lte_pairs)
        finally:
            CFG["drop_dead"] = keep
    pairs = rest_pairs + lte_pairs
    alive_stats = (ctl_note + "\n" if ctl_note else "") + f"обычные: {st_rest}\nLTE (найдено в источниках: {len(lte_pairs)}): {st_lte}"
    # pairs уже отсортированы по пингу: берём самые быстрые, LTE отдельно
    lte = [p for p in pairs if p[3]][: CFG["lte_count"]]
    regular = [p for p in pairs if not p[3]][: CFG["regular_count"]]
    chosen = regular + lte
    if CFG.get("single_auto", True):
        # одна запись: автовыбор по самым быстрым серверам. Меньше серверов — быстрее Happ проверяет автовыбор.
        n_max = CFG.get("auto_max", 15)
        chosen = chosen[:n_max]
        regular = [p for p in regular if p in chosen]
        lte = [p for p in lte if p in chosen]
    if not chosen:  # ни один сервер не прошёл проверку — старый файл не трогаем
        print("Живых серверов нет, выход без изменений")
        return
    shortage = []
    if len(lte) < CFG["lte_count"]:
        shortage.append(f"LTE: нашлось {len(lte)} из {CFG['lte_count']}")
    if len(regular) < CFG["regular_count"]:
        shortage.append(f"обычных: нашлось {len(regular)} из {CFG['regular_count']}")

    geo = geolocate([o for _, o, _, _ in regular])

    # 1-я запись: автовыбор по этим быстрым серверам; дальше по одной записи на сервер, LTE внизу
    configs = [_auto_config(CFG["auto_name"], [(n, o) for n, o, _, _ in chosen])]
    counts = {}
    if CFG.get("single_auto", True):
        regular, lte = [], []
    for i, (n, o, _, _) in enumerate(regular, 1):
        flag, country = geo.get(id(o)) or ("🌐", "Сервер")
        emoji, label = label_of(o)
        configs.append(_auto_config(
            CFG["regular_name"].format(flag=flag, emoji=emoji, country=country, label=label), [(n, o)]))
    for i, (n, o, _, _) in enumerate(lte, 1):
        emoji, label = label_of(o)
        configs.append(_auto_config(CFG["lte_name"].format(n=i, emoji=emoji, label=label), [(n, o)]))
    if CFG.get("same_set"):
        # 30 записей с разными названиями, но внутри все один и тот же набор самых быстрых серверов
        n_max = CFG.get("auto_max", 15)
        auto_pool = [(n, o) for n, o, _, _ in chosen[:n_max]]          # общий автовыбор: всё подряд
        reg_pool = [(n, o) for n, o, _, _ in regular[:n_max]]         # обычные записи: только обычные серверы
        lte_pool = [(n, o) for n, o, _, _ in lte[:n_max]]             # LTE/обход записи: только LTE/обход
        if not lte_pool:  # LTE/обход в источниках не нашлись — не оставляем пустые записи
            lte_pool = reg_pool
            shortage.append("LTE/обход в источниках не найдено, LTE-записи взяты из обычных")
        configs = [_auto_config(CFG["auto_name"], auto_pool)]
        configs += [_auto_config(t, reg_pool) for t in CFG["regular_names"]]
        configs += [_auto_config(CFG["lte_name"].format(n=i), lte_pool)
                    for i in range(1, CFG["lte_count"] + 1)]
    base = chosen

    OUT.mkdir(exist_ok=True)
    (OUT / "report.txt").write_text("\n".join(report + [
        f"обновлено: {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC",
        f"уникальных серверов скачано: {len(seen)}",
        f"серверов в автовыборе: {len(chosen)}",
        f"записей в подписке: {len(configs)}",
        alive_stats,
    ] + [f"не хватило: {x}" for x in shortage]), encoding="utf-8")
    body = json.dumps(configs, ensure_ascii=False, separators=(",", ":"))
    (OUT / "halyava_vpn.json").write_text(body, encoding="utf-8")
    # Вариант с названием: Happ читает строки "#profile-title: ..." в начале тела подписки
    title = CFG.get("profile_title", "halyava_vpn")[:25]
    interval = CFG.get("profile_update_interval", 1)
    (OUT / "halyava_vpn_named.json").write_text(
        f"#profile-title: {title}\n#profile-update-interval: {interval}\n{body}", encoding="utf-8")
    print(f"Записей: {len(configs)}, в автовыборе: {len(chosen)}, LTE: {len(lte)}, обычных: {len(regular)}")


if __name__ == "__main__":
    main()

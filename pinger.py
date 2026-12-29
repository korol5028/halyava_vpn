"""Проверка серверов через прокси: Xray + GET через каждый сервер. Ответили (200/204) — живой."""
import json
import os
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

BASE_PORT = 21000


def _wait_port(port: int, proc, tries: int = 50) -> bool:
    for _ in range(tries):
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def _curl_ms(port: int, url: str, timeout: int):
    best = None
    for _ in range(2):
        try:
            r = subprocess.run(
                ["curl", "-s", "-o", os.devnull, "-w", "%{http_code} %{time_total}",
                 "--socks5-hostname", f"127.0.0.1:{port}", "-m", str(timeout), url],
                capture_output=True, text=True, timeout=timeout + 3)
            code, t = r.stdout.split()
            if code in ("200", "204"):
                ms = float(t) * 1000
                best = ms if best is None else min(best, ms)
        except Exception:
            pass
    return best


def _test_batch(outbounds: list, xray: str, url: str, timeout: int, workers: int) -> list:
    if not outbounds:
        return []
    inbounds, outs, rules = [], [], []
    for i, ob in enumerate(outbounds):
        inbounds.append({"tag": f"in{i}", "listen": "127.0.0.1", "port": BASE_PORT + i,
                         "protocol": "socks", "settings": {"udp": False}})
        outs.append(dict(ob, tag=f"out{i}"))
        rules.append({"type": "field", "inboundTag": [f"in{i}"], "outboundTag": f"out{i}"})
    cfg = {"log": {"loglevel": "none"}, "inbounds": inbounds,
           "outbounds": outs + [{"tag": "direct", "protocol": "freedom"}],
           "routing": {"rules": rules}}
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    proc = subprocess.Popen([xray, "run", "-c", f.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not _wait_port(BASE_PORT + len(outbounds) - 1, proc):
            if len(outbounds) == 1:
                return [None]
            mid = len(outbounds) // 2
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
            return (_test_batch(outbounds[:mid], xray, url, timeout, workers)
                    + _test_batch(outbounds[mid:], xray, url, timeout, workers))
        with ThreadPoolExecutor(workers) as ex:
            return list(ex.map(lambda i: _curl_ms(BASE_PORT + i, url, timeout), range(len(outbounds))))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        os.unlink(f.name)


def measure(pairs: list, xray: str, url: str, timeout: int = 8, batch: int = 40,
            workers: int = 20, budget: int = 900) -> dict:
    start = time.time()
    ms = {}
    for s in range(0, len(pairs), batch):
        if time.time() - start > budget:
            break
        chunk = pairs[s:s + batch]
        for p, v in zip(chunk, _test_batch([p[1] for p in chunk], xray, url, timeout, workers)):
            ms[id(p)] = v
    return ms


def rank_by_ping(pairs: list, xray: str, url: str, timeout: int = 8, batch: int = 40,
                 workers: int = 20, budget: int = 900, drop_dead: bool = True,
                 rounds: int = 5, min_ok: int = 3):
    """Проверяем все серверы `rounds` раз. Живой = ответил хотя бы в `min_ok` проходах.
    Сортировка по медианному времени ответа."""
    hist = {id(p): [] for p in pairs}
    tested = set()
    for _ in range(rounds):
        ms = measure(pairs, xray, url, timeout, batch, workers, budget)
        for p in pairs:
            if id(p) in ms:
                tested.add(id(p))
                hist[id(p)].append(ms[id(p)])
    def med(v):
        v = sorted(v)
        return v[len(v) // 2]
    ok = {k: v for k, v in hist.items() if sum(x is not None for x in v) >= min_ok}
    alive = sorted((p for p in pairs if id(p) in ok),
                   key=lambda p: med([x for x in hist[id(p)] if x is not None]))
    untested = [p for p in pairs if id(p) not in tested]
    dead = [p for p in pairs if id(p) in tested and id(p) not in ok]
    out = alive + untested + ([] if drop_dead else dead)
    stats = (f"проверка через прокси ({rounds} проходов, живой если ответил в {min_ok}): "
             f"живых {len(alive)}, мёртвых {len(dead)}, не успели {len(untested)}")
    return out, stats


def selftest(xray: str, url: str, timeout: int = 8):
    cfg = {"log": {"loglevel": "none"},
           "inbounds": [{"tag": "in0", "listen": "127.0.0.1", "port": BASE_PORT - 1, "protocol": "socks",
                         "settings": {"udp": False}}],
           "outbounds": [{"tag": "direct", "protocol": "freedom"}],
           "routing": {"rules": [{"type": "field", "inboundTag": ["in0"], "outboundTag": "direct"}]}}
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    try:
        proc = subprocess.Popen([xray, "run", "-c", f.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        os.unlink(f.name)
        return None
    try:
        if not _wait_port(BASE_PORT - 1, proc):
            return None
        return _curl_ms(BASE_PORT - 1, url, timeout)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        os.unlink(f.name)

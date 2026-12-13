from __future__ import annotations

import random
import sys
import threading
import time
from urllib.parse import urlsplit

import requests

from . import runlog, waf

MAX_BYTES = 8_000_000
DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")


BLOCK_STATUS = (403, 406, 429, 503)
ADAPT_STREAK = 3
ADAPT_CALM_SEC = 120.0
ADAPT_MAX_SCALE = 8
ADAPT_BASE = 0.5


def stealth_profile(level):
    level = (level or "").lower()
    if level == "high":
        return {"rps": 0.5, "delay": 0.5, "jitter": 1.5}
    if level == "medium":
        return {"rps": 1.0, "delay": 0.2, "jitter": 0.6}
    if level == "low":
        return {"rps": 3.0, "delay": 0.0, "jitter": 0.2}
    return {"rps": 0.0, "delay": 0.0, "jitter": 0.0}


def _retry_after(resp, attempt):
    ra = resp.headers.get("Retry-After")
    if ra:
        try:
            return min(10.0, float(ra))
        except Exception:
            pass
    return min(8.0, 1.0 * (2 ** attempt))


class Client:
    def __init__(self, timeout=10.0, delay=0.0, headers=None, cookie=None,
                 user_agent=None, retries=2, proxy=None, verify=True,
                 max_bytes=MAX_BYTES, rps=0.0, verbose=False, logpath=None,
                 jitter=0.0, cookies=None, max_rps=0.0, adapt=True):
        self.timeout = timeout
        self.delay = delay
        self.jitter = jitter
        self.retries = retries
        self.max_bytes = max_bytes
        self.verbose = verbose
        self._logfh = None
        if logpath:
            try:
                self._logfh = open(logpath, "a", encoding="utf-8")
                self._logfh.write("\n# xpars %s\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
                self._logfh.flush()
            except Exception:
                self._logfh = None
        self.min_interval = (1.0 / rps) if rps and rps > 0 else 0.0
        self.global_interval = (1.0 / max_rps) if max_rps and max_rps > 0 else 0.0
        self.adapt = adapt
        self._host_last = {}
        self._global_last = 0.0
        self._scale = {}
        self._streak = {}
        self._last_block = {}
        self._rlock = threading.Lock()
        self.session = requests.Session()
        self.session.headers["User-Agent"] = user_agent or DEFAULT_UA
        self.session.verify = verify
        if proxy:
            self.session.proxies.update({"http": proxy, "https": proxy})
        if cookie:
            self.session.headers["Cookie"] = cookie
        for ck in cookies or []:
            try:
                self.session.cookies.set(
                    ck.get("name"), ck.get("value"),
                    domain=(ck.get("domain") or "").lstrip("."),
                    path=ck.get("path") or "/")
            except Exception:
                pass
        for raw in headers or []:
            key, _, value = raw.partition(":")
            if key.strip():
                self.session.headers[key.strip()] = value.strip()

    def _read_capped(self, resp):
        try:
            raw = resp.raw.read(self.max_bytes + 1, decode_content=True)
        except Exception:
            return
        if raw is not None:
            resp._content = raw[:self.max_bytes]
            resp._content_consumed = True

    def _log(self, method, url, status, t0=None, resp=None):
        rl = runlog.get()
        if rl.active:
            ms = int((time.monotonic() - t0) * 1000) if t0 else None
            size = None
            if resp is not None:
                try:
                    size = len(resp._content or b"")
                except Exception:
                    size = None
            rl.request(method, url, status, ms, size)
        if not self.verbose and self._logfh is None:
            return
        try:
            u = url if len(url) <= 180 else url[:177] + "..."
            line = "[req] %-4s %s -> %s\n" % (method, u, status)
            if self.verbose:
                try:
                    sys.stderr.write(line)
                except UnicodeEncodeError:
                    sys.stderr.write(line.encode("ascii", "replace").decode("ascii"))
                sys.stderr.flush()
            if self._logfh is not None:
                try:
                    self._logfh.write(line)
                    self._logfh.flush()
                except Exception:
                    pass
        except Exception:
            pass

    def _host_interval(self, host):
        scale = self._scale.get(host, 1)
        if scale <= 1:
            return self.min_interval
        return max(self.min_interval, ADAPT_BASE) * scale

    def _throttle(self, url):
        try:
            host = urlsplit(url).hostname or ""
        except Exception:
            host = ""
        while True:
            with self._rlock:
                gap = self._host_interval(host)
                if gap <= 0 and self.global_interval <= 0:
                    return
                now = time.monotonic()
                wait = max(gap - (now - self._host_last.get(host, -1e9)),
                           self.global_interval - (now - self._global_last))
                if wait <= 0:
                    self._host_last[host] = now
                    self._global_last = now
                    return
            time.sleep(wait)

    def _adapt(self, url, status, resp=None):
        if not self.adapt:
            return
        try:
            host = urlsplit(url).hostname or ""
        except Exception:
            return
        blocked = not isinstance(status, int) or status in BLOCK_STATUS
        if not blocked and resp is not None:
            try:
                blocked = waf.blocked(resp)
            except Exception:
                blocked = False
        change = None
        now = time.monotonic()
        with self._rlock:
            scale = self._scale.get(host, 1)
            if blocked:
                self._last_block[host] = now
                streak = self._streak.get(host, 0) + 1
                if streak >= ADAPT_STREAK:
                    streak = 0
                    if scale < ADAPT_MAX_SCALE:
                        self._scale[host] = scale * 2
                        change = "yavaslama"
                self._streak[host] = streak
            else:
                self._streak[host] = 0
                if scale > 1 and now - self._last_block.get(host, 0.0) >= ADAPT_CALM_SEC:
                    self._scale[host] = scale // 2
                    self._last_block[host] = now
                    change = "hizlanma"
            if change:
                gap = self._host_interval(host)
        if change:
            rps = round(1.0 / gap, 3) if gap > 0 else 0
            runlog.get().event(change, host=host, rps=rps, durum=status)
            if self.verbose:
                try:
                    sys.stderr.write("[%s] %s -> saniyede %s istek\n" % (change, host, rps))
                except Exception:
                    pass

    def request(self, method, url, data=None, json=None, headers=None, files=None,
                cookies=None):
        last = None
        for attempt in range(self.retries + 1):
            self._throttle(url)
            t0 = time.monotonic()
            try:
                resp = self.session.request(method, url, data=data, json=json,
                                            files=files, headers=headers,
                                            cookies=cookies,
                                            timeout=self.timeout,
                                            allow_redirects=True, stream=True)
            except Exception as exc:
                last = exc
                self._log(method, url, "err: " + type(exc).__name__, t0)
                self._adapt(url, None)
                continue
            if resp.status_code in (429, 502, 503, 504) and attempt < self.retries:
                self._adapt(url, resp.status_code)
                wait = _retry_after(resp, attempt)
                self._log(method, url, "%d retry" % resp.status_code, t0)
                try:
                    resp.close()
                except Exception:
                    pass
                last = resp
                time.sleep(wait)
                continue
            self._read_capped(resp)
            self._adapt(url, resp.status_code, resp)
            self._log(method, url, resp.status_code, t0, resp)
            pause = self.delay
            if self.jitter:
                pause += random.uniform(0, self.jitter)
            if pause:
                time.sleep(pause)
            return resp
        if isinstance(last, Exception):
            raise last
        return last

    def get(self, url, headers=None, cookies=None):
        return self.request("GET", url, headers=headers, cookies=cookies)

    def post(self, url, data, multipart=False):
        if multipart:
            files = {k: (None, "" if v is None else str(v)) for k, v in data.items()}
            return self.request("POST", url, files=files)
        return self.request("POST", url, data=data)

    def post_json(self, url, obj):
        return self.request("POST", url, json=obj)

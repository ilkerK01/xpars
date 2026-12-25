from __future__ import annotations

import random
import sys
import threading
import time
from urllib.parse import urlsplit

import requests

from . import pulse, runlog, waf

DROP_RETRY_FREE = 6

LOCAL_ERRORS = (requests.exceptions.InvalidHeader, requests.exceptions.InvalidURL,
                requests.exceptions.MissingSchema, requests.exceptions.InvalidSchema,
                requests.exceptions.URLRequired, UnicodeError, ValueError, TypeError)

MAX_BYTES = 8_000_000
DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")


BLOCK_STATUS = (403, 406, 429, 503)
ADAPT_STREAK = 3
ADAPT_CALM_SEC = 120.0
ADAPT_MAX_SCALE = 8
ADAPT_BASE = 0.5
DEFAULT_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
DEFAULT_LANG = "en-US,en;q=0.9"
ADAPT_PATHS = 2


def stealth_profile(level):
    level = (level or "").lower()
    if level == "high":
        return {"rps": 0.5, "delay": 0.5, "jitter": 1.5}
    if level == "medium":
        return {"rps": 1.0, "delay": 0.2, "jitter": 0.6}
    if level == "low":
        return {"rps": 3.0, "delay": 0.0, "jitter": 0.2}
    return {"rps": 0.0, "delay": 0.0, "jitter": 0.0}


RATE_WAITS = (1.0, 2.0, 5.0, 15.0)
RATE_MAX_WAIT = 60.0
RATE_GIVEUPS = 2
RATE_CALM = 5


def _host_path(url):
    try:
        sp = urlsplit(url)
        return sp.hostname or "", sp.path or "/"
    except Exception:
        return "", "/"


def _rate_hint(resp):
    ra = (resp.headers.get("Retry-After") or "").strip()
    if not ra:
        return None
    try:
        return max(0.0, float(ra))
    except Exception:
        pass
    try:
        from email.utils import parsedate_to_datetime
        return max(0.0, parsedate_to_datetime(ra).timestamp() - time.time())
    except Exception:
        return None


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
                 jitter=0.0, cookies=None, max_rps=0.0, adapt=True, rate_waits=RATE_WAITS):
        self.timeout = timeout
        self.delay = delay
        self.jitter = jitter
        self.retries = retries
        self._path_ok = set()
        self._path_drop = {}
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
        self._streak_paths = {}
        self._last_block = {}
        self._pscale = {}
        self._pstreak = {}
        self._plast_block = {}
        self._path_last = {}
        self.rate_waits = tuple(rate_waits or ())
        self._cool = {}
        self._rate_giveup = {}
        self._rate_calm = {}
        self.rate_waited = 0.0
        self._rlock = threading.Lock()
        self.session = requests.Session()
        self.session.headers["User-Agent"] = user_agent or DEFAULT_UA
        self.session.headers["Accept"] = DEFAULT_ACCEPT
        self.session.headers["Accept-Language"] = DEFAULT_LANG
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
        pulse.beat()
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

    def _path_interval(self, host, path):
        scale = self._pscale.get((host, path), 1)
        if scale <= 1:
            return 0.0
        return max(self.min_interval, ADAPT_BASE) * scale

    def _throttle(self, url):
        host, path = _host_path(url)
        pk = (host, path)
        while True:
            with self._rlock:
                gap = self._host_interval(host)
                pgap = self._path_interval(host, path)
                now = time.monotonic()
                cool = self._cool.get(host, 0.0) - now
                if gap <= 0 and pgap <= 0 and self.global_interval <= 0 and cool <= 0:
                    return
                wait = max(gap - (now - self._host_last.get(host, -1e9)),
                           pgap - (now - self._path_last.get(pk, -1e9)),
                           self.global_interval - (now - self._global_last), cool)
                if wait <= 0:
                    self._host_last[host] = now
                    self._global_last = now
                    if pgap > 0:
                        self._path_last[pk] = now
                    return
            time.sleep(wait)

    def _rate_wait(self, url, resp, n):
        try:
            host = urlsplit(url).hostname or ""
        except Exception:
            host = ""
        with self._rlock:
            if self._rate_giveup.get(host, 0) >= RATE_GIVEUPS:
                return None
            if n >= len(self.rate_waits):
                self._rate_giveup[host] = self._rate_giveup.get(host, 0) + 1
                self._rate_calm[host] = 0
                return None
            hint = _rate_hint(resp)
            wait = self.rate_waits[n] if hint is None else max(hint, self.rate_waits[n])
            wait = min(RATE_MAX_WAIT, wait)
            now = time.monotonic()
            if self._cool.get(host, 0.0) < now + wait:
                self._cool[host] = now + wait
            self.rate_waited += wait
        runlog.get().event("hiz-siniri-bekleme", host=host, sn=round(wait, 1), deneme=n + 1)
        return wait

    def _rate_ok(self, url, waited=False):
        if not self._rate_giveup:
            return
        try:
            host = urlsplit(url).hostname or ""
        except Exception:
            return
        with self._rlock:
            if not self._rate_giveup.get(host):
                return
            calm = self._rate_calm.get(host, 0) + 1
            if waited or calm >= RATE_CALM:
                self._rate_giveup[host] = 0
                calm = 0
            self._rate_calm[host] = calm

    def _drop_ok(self, url):
        pk = _host_path(url)
        with self._rlock:
            self._path_ok.add(pk)

    def _drop_seen(self, url):
        pk = _host_path(url)
        with self._rlock:
            n = self._path_drop.get(pk, 0) + 1
            self._path_drop[pk] = n
            return pk in self._path_ok and n > DROP_RETRY_FREE

    def _adapt(self, url, status, resp=None):
        if not self.adapt:
            return
        host, path = _host_path(url)
        if not host:
            return
        pk = (host, path)
        blocked = not isinstance(status, int) or status in BLOCK_STATUS
        if not blocked and resp is not None:
            try:
                blocked = waf.blocked(resp)
            except Exception:
                blocked = False
        changes = []
        now = time.monotonic()
        with self._rlock:
            scale = self._scale.get(host, 1)
            pscale = self._pscale.get(pk, 1)
            if blocked:
                self._plast_block[pk] = now
                pstreak = self._pstreak.get(pk, 0) + 1
                if pstreak >= ADAPT_STREAK:
                    pstreak = 0
                    if pscale < ADAPT_MAX_SCALE:
                        self._pscale[pk] = pscale * 2
                        changes.append(("yavaslama", path))
                self._pstreak[pk] = pstreak
                seen = self._streak_paths.setdefault(host, set())
                seen.add(path)
                if len(seen) >= ADAPT_PATHS:
                    self._last_block[host] = now
                if len(seen) >= ADAPT_STREAK:
                    seen.clear()
                    if scale < ADAPT_MAX_SCALE:
                        self._scale[host] = scale * 2
                        changes.append(("yavaslama", None))
                self._streak[host] = len(seen)
            else:
                self._streak[host] = 0
                if host in self._streak_paths:
                    self._streak_paths[host].clear()
                self._pstreak[pk] = 0
                if pscale > 1 and now - self._plast_block.get(pk, 0.0) >= ADAPT_CALM_SEC:
                    self._pscale[pk] = pscale // 2
                    self._plast_block[pk] = now
                    changes.append(("hizlanma", path))
                if scale > 1 and now - self._last_block.get(host, 0.0) >= ADAPT_CALM_SEC:
                    self._scale[host] = scale // 2
                    self._last_block[host] = now
                    changes.append(("hizlanma", None))
            gaps = [(c, pth, self._host_interval(host) if pth is None
                     else self._path_interval(host, pth)) for c, pth in changes]
        for change, pth, gap in gaps:
            rps = round(1.0 / gap, 3) if gap > 0 else 0
            if pth is None:
                runlog.get().event(change, host=host, rps=rps, durum=status)
            else:
                runlog.get().event(change, host=host, yol=pth, rps=rps, durum=status)
            if self.verbose:
                try:
                    sys.stderr.write("[%s] %s%s -> saniyede %s istek\n"
                                     % (change, host, pth or "", rps))
                except Exception:
                    pass

    def request(self, method, url, data=None, json=None, headers=None, files=None,
                cookies=None):
        last = None
        attempt = -1
        waits = 0
        while attempt < self.retries:
            attempt += 1
            self._throttle(url)
            t0 = time.monotonic()
            try:
                resp = self.session.request(method, url, data=data, json=json,
                                            files=files, headers=headers,
                                            cookies=cookies,
                                            timeout=self.timeout,
                                            allow_redirects=True, stream=True)
            except LOCAL_ERRORS as exc:
                self._log(method, url, "yerel: " + type(exc).__name__, t0)
                raise exc
            except Exception as exc:
                last = exc
                self._log(method, url, "err: " + type(exc).__name__, t0)
                if attempt == 0:
                    self._adapt(url, None)
                if self._drop_seen(url):
                    break
                continue
            if resp.status_code == 429:
                if self._rate_wait(url, resp, waits) is not None:
                    waits += 1
                    attempt -= 1
                    self._adapt(url, 429)
                    self._log(method, url, "429 bekle", t0)
                    try:
                        resp.close()
                    except Exception:
                        pass
                    last = resp
                    continue
            else:
                self._rate_ok(url, bool(waits))
            if resp.status_code in (502, 503, 504) and attempt < self.retries:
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
            self._drop_ok(url)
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

    def post_file(self, url, data, field, filename, content=b"xpars", ctype="text/plain"):
        files = {k: (None, "" if v is None else str(v)) for k, v in (data or {}).items()}
        files[field] = (filename, content, ctype)
        return self.request("POST", url, files=files)

    def post_json(self, url, obj):
        return self.request("POST", url, json=obj)

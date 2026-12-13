from __future__ import annotations

import threading

CACHE_TYPES = ("script", "stylesheet")
_DROP = ("content-encoding", "content-length", "transfer-encoding", "set-cookie")


class ResCache:

    def __init__(self, max_bytes=64 << 20, item_max=4 << 20):
        self.max_bytes = max_bytes
        self.item_max = item_max
        self.items = {}
        self.size = 0
        self.hits = 0
        self.lock = threading.Lock()

    @staticmethod
    def _key(rq):
        if rq.method != "GET" or rq.resource_type not in CACHE_TYPES \
                or not rq.url.startswith("http"):
            return None
        return rq.url

    def attach(self, ctx):
        ctx.on("response", self.store)

    def serve(self, route):
        rq = route.request
        k = self._key(rq)
        if k is None:
            return False
        with self.lock:
            hit = self.items.get(k)
        if hit is None:
            return False
        try:
            rq._xpars_cache = True
        except Exception:
            pass
        route.fulfill(status=hit[0], headers=hit[1], body=hit[2])
        self.hits += 1
        return True

    def store(self, resp):
        try:
            rq = resp.request
            if getattr(rq, "_xpars_cache", False) or resp.status != 200:
                return
            k = self._key(rq)
            if k is None or getattr(resp, "from_service_worker", False):
                return
            hdrs = resp.headers
            cc = (hdrs.get("cache-control") or "").lower()
            if "no-store" in cc or "cookie" in (hdrs.get("vary") or "").lower():
                return
            try:
                if int(hdrs.get("content-length") or 0) > self.item_max:
                    return
            except ValueError:
                pass
            with self.lock:
                if k in self.items:
                    return
            body = resp.body()
            if len(body) > self.item_max:
                return
            keep = {n: v for n, v in hdrs.items() if n.lower() not in _DROP}
            with self.lock:
                if k not in self.items and self.size + len(body) <= self.max_bytes:
                    self.items[k] = (200, keep, body)
                    self.size += len(body)
        except Exception:
            pass

from __future__ import annotations

import json
import os
import secrets
import threading
import time

from urllib.parse import urlencode

from . import confirm, memguard, pulse, rcache, refine, runlog

_LAUNCH_ARGS = ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu",
                "--disable-blink-features=AutomationControlled",
                "--disable-background-timer-throttling",
                "--disable-renderer-backgrounding"]

_KEEP_TYPES = {"xhr", "fetch", "document", "script"}

_FORMS_JS = """() => Array.from(document.forms).map(f => ({
    action: f.action || location.href,
    method: (f.method || 'get').toLowerCase(),
    fields: Array.from(f.elements).filter(e => e.name && e.type !== 'file').map(e => e.name),
    files: Array.from(f.elements).filter(e => e.name && e.type === 'file').map(e => e.name),
    multipart: (f.enctype || '').toLowerCase().indexOf('multipart') >= 0
}))"""


def available():
    try:
        import playwright.sync_api  # noqa: F401
        return True
    except Exception:
        return False


def _in_scope(url, seed_hosts, seed_rdns, mode, scope):
    if not scope.permitted(url):
        return False
    h = refine.host(url)
    if not h:
        return False
    if mode == "subdomains":
        return any(h == r or h.endswith("." + r) for r in seed_rdns)
    return h in seed_hosts


def _links(page):
    try:
        return page.eval_on_selector_all(
            "a[href], area[href]", "els => els.map(e => e.href)") or []
    except Exception:
        return []


def _forms(page):
    try:
        return page.evaluate(_FORMS_JS) or []
    except Exception:
        return []


def _load_journal(path):
    done, starts = {}, {}
    if not path or not os.path.exists(path):
        return done, starts
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                rec = json.loads(line)
            except Exception:
                continue
            u = rec.get("u")
            if rec.get("t") == "s":
                starts[u] = starts.get(u, 0) + 1
            elif rec.get("t") == "d":
                done[u] = rec
    return done, starts


def _jwrite(path, rec):
    if not path:
        return
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")
        fh.flush()
        try:
            os.fsync(fh.fileno())
        except Exception:
            pass


def render_crawl(seeds, scope, mode="strict", timeout=12.0, max_pages=30,
                 per_host=8, forms_out=None, on_progress=None, user_agent=None,
                 headers=None, rps=0.0, stall_limit=None, stall_exit=None,
                 journal=None, cache=True, recycle=None, block_media=True):
    if not available():
        return set()
    seeds = [refine.normalize(s) for s in seeds]
    seeds = [s for s in seeds if scope.permitted(s)]
    if not seeds:
        return set()
    seed_hosts = {refine.host(s) for s in seeds}
    seed_rdns = {refine.registered_domain(h) for h in seed_hosts}
    endpoints = set()
    host_count = {}
    visited = set()
    frontier = list(seeds)
    done_j, starts = _load_journal(journal)
    for u, rec in done_j.items():
        visited.add(u)
        h = refine.host(u)
        host_count[h] = host_count.get(h, 0) + 1
        endpoints.update(rec.get("e") or [])
        if forms_out is not None:
            forms_out.extend(rec.get("f") or [])
        frontier.extend(x for x in rec.get("l") or [] if x not in done_j)
    dead = {u for u, n in starts.items() if u not in done_j and n >= 2}
    again = [u for u, n in starts.items() if u not in done_j and n == 1]
    for u in dead:
        visited.add(u)
        h = refine.host(u)
        host_count[h] = host_count.get(h, 0) + 1
    frontier = again + frontier
    hard = bool(journal and stall_exit)
    guard = confirm._start_guard(stall_exit if hard else None, "render-acilis")
    try:
        pw = confirm.start_playwright()
    except Exception as exc:
        if guard is not None:
            guard.cancel()
        runlog.get().error("render-acilis", exc)
        if hard and not confirm._setup_error(exc):
            stall_exit("render-acilis-hata")
        return endpoints
    tag = "xpars" + secrets.token_hex(6)
    wd = {"tick": None, "killed": False, "kill_t": 0.0, "label": None, "lost": False,
          "fail": False}
    stop = threading.Event()
    limit = stall_limit or max(60.0, timeout * 6)

    def _watch():
        from .confirm import _kill_tagged
        while not stop.wait(2.0):
            t = wd["tick"]
            if wd["killed"]:
                if t is not None and stall_exit and time.monotonic() - wd["kill_t"] > 30:
                    stall_exit("render:%s" % wd["label"])
                continue
            if t is not None and time.monotonic() - t > limit:
                wd["killed"] = True
                wd["kill_t"] = time.monotonic()
                runlog.get().error("render-takildi",
                                   RuntimeError("%d sn ilerleme yok" % int(time.monotonic() - t)),
                                   sayfa=wd["label"])
                if hard:
                    stall_exit("render:%s" % wd["label"])
                _kill_tagged(tag)

    threading.Thread(target=_watch, daemon=True).start()
    try:
        gap = (1.0 / rps) if rps and rps > 0 else 0.0
        last = [0.0]
        rc = rcache.ResCache() if cache else None

        def _route(route):
            try:
                rq = route.request
                if block_media and rq.resource_type in ("image", "media", "font") \
                        and not rq.url.startswith("data:"):
                    route.abort()
                    return
                if confirm.READ_ONLY and rq.method not in confirm.READ_METHODS:
                    route.abort()
                    return
                if gap and route.request.is_navigation_request():
                    w = gap - (time.monotonic() - last[0])
                    if w > 0:
                        time.sleep(w)
                    last[0] = time.monotonic()
                if rc is not None and rc.serve(route):
                    return
            except Exception:
                pass
            try:
                route.fallback()
            except Exception:
                try:
                    route.continue_()
                except Exception:
                    pass

        def _open():
            browser = pw.chromium.launch(headless=True,
                                         args=list(_LAUNCH_ARGS) + ["--xpars-tag=" + tag])
            kw = {"ignore_https_errors": True}
            if user_agent:
                kw["user_agent"] = user_agent
            ctx = browser.new_context(**kw)
            if headers:
                try:
                    ctx.set_extra_http_headers(dict(headers))
                except Exception:
                    pass
            if gap or rc is not None or block_media or confirm.READ_ONLY:
                try:
                    ctx.route("**/*", _route)
                except Exception:
                    pass
            if rc is not None:
                try:
                    rc.attach(ctx)
                except Exception:
                    pass
            ctx.set_default_navigation_timeout(int(timeout * 1000))
            ctx.set_default_timeout(int(timeout * 1000))
            return browser, ctx

        def _close(browser, ctx):
            for closer in (ctx.close, browser.close):
                try:
                    closer()
                except Exception:
                    pass

        browser, ctx = _open()
        if guard is not None:
            guard.cancel()
        every = confirm.RECYCLE_PAGES if recycle is None else (recycle or 0)
        served = 0
        crashes = 0
        requeued = set()
        while frontier and len(visited) < max_pages and not wd["killed"]:
            memguard.wait_room("render")
            if every and served >= every:
                wd["label"] = "render-yenileme"
                wd["tick"] = time.monotonic()
                pulse.beat()
                _close(browser, ctx)
                browser, ctx = _open()
                wd["tick"] = None
                served = 0
                runlog.get().event("render-yenileme", sayfa=len(visited))
            url = frontier.pop(0)
            if url in visited:
                continue
            h = refine.host(url)
            if host_count.get(h, 0) >= per_host:
                continue
            visited.add(url)
            host_count[h] = host_count.get(h, 0) + 1
            served += 1
            captured = set()
            wd["label"] = url
            wd["tick"] = time.monotonic()
            pulse.beat()
            _jwrite(journal, {"t": "s", "u": url})
            links, forms = [], []
            page = None
            crash = [False]
            try:
                page = ctx.new_page()
                runlog.get().watch_page(page)
                page.on("crash", lambda *_: crash.__setitem__(0, True))
                page.on("request", lambda req, c=captured: c.add((req.resource_type, req.url)))
                page.goto(url, wait_until="domcontentloaded")
                try:
                    page.wait_for_load_state("networkidle", timeout=int(timeout * 1000))
                except Exception:
                    pass
                confirm._ensure(pw)
                page.wait_for_timeout(400)
                links = _links(page)
                confirm._ensure(pw)
                forms = _forms(page)
            except Exception as exc:
                if confirm._lost_error(exc):
                    wd["lost"] = True
                elif confirm._crash_error(exc):
                    crash[0] = True
            finally:
                if page is not None and not wd["lost"] and not confirm._driver_gone(pw):
                    try:
                        page.close()
                    except Exception:
                        pass
            if wd["lost"] or confirm._driver_gone(pw):
                wd["lost"] = True
                break
            if wd["killed"]:
                break
            if not crash[0]:
                try:
                    crash[0] = not browser.is_connected()
                except Exception:
                    crash[0] = True
            if crash[0]:
                crashes += 1
                runlog.get().error("render-coktu", RuntimeError("tarayici ya da sekme coktu"),
                                   sayfa=url)
                if crashes > 5:
                    raise RuntimeError("render tarayicisi %d kez coktu" % crashes)
                wd["label"] = "render-coktu-yeniden"
                _close(browser, ctx)
                browser, ctx = _open()
                wd["tick"] = None
                served = 0
                if url not in requeued:
                    requeued.add(url)
                    visited.discard(url)
                    host_count[h] -= 1
                    frontier.append(url)
                continue
            crashes = 0
            wd["tick"] = None
            page_eps, page_posts, page_links = set(), [], []
            for rtype, ru in captured:
                if rtype not in _KEEP_TYPES:
                    continue
                cand = (ru or "").split("#")[0]
                if cand.startswith(("http://", "https://")) \
                        and _in_scope(cand, seed_hosts, seed_rdns, mode, scope):
                    page_eps.add(cand)
            for href in links:
                absu = (href or "").split("#")[0]
                if not absu.startswith(("http://", "https://")):
                    continue
                if not _in_scope(absu, seed_hosts, seed_rdns, mode, scope):
                    continue
                page_eps.add(absu)
                if absu not in visited and len(frontier) < max_pages * 4:
                    frontier.append(absu)
                    page_links.append(absu)
            for form in forms:
                action = (form.get("action") or url).split("#")[0]
                fields = form.get("fields") or []
                files = form.get("files") or []
                if not (fields or files) \
                        or not _in_scope(action, seed_hosts, seed_rdns, mode, scope):
                    continue
                if form.get("method") == "post":
                    page_posts.append({"action": action, "fields": fields, "values": {},
                                       "page": url,
                                       "files": files,
                                       "multipart": bool(form.get("multipart"))})
                elif not fields:
                    continue
                else:
                    q = urlencode([(f, "1") for f in fields])
                    page_eps.add(action + ("&" if "?" in action else "?") + q)
            endpoints.update(page_eps)
            if forms_out is not None:
                forms_out.extend(page_posts)
            _jwrite(journal, {"t": "d", "u": url, "e": sorted(page_eps), "f": page_posts,
                              "l": page_links})
            if on_progress is not None:
                try:
                    on_progress(len(visited), max_pages, h)
                except Exception:
                    pass
        if wd["killed"] and not wd["lost"]:
            wd["label"] = "kapatma"
            wd["tick"] = time.monotonic()
            pulse.beat()
        if not wd["lost"]:
            _close(browser, ctx)
    except Exception as exc:
        if confirm._lost_error(exc):
            wd["lost"] = True
        else:
            wd["fail"] = not confirm._setup_error(exc)
            runlog.get().error("render-hata", exc, sayfa=wd["label"])
    finally:
        if guard is not None:
            guard.cancel()
        if wd["lost"] or confirm._driver_gone(pw):
            wd["lost"] = True
            runlog.get().error("render-surucu-koptu", RuntimeError(confirm.DRIVER_LOST),
                               sayfa=wd["label"])
            wd["tick"] = None
            stop.set()
            if hard:
                stall_exit("render-surucu-koptu:%s" % wd["label"])
            confirm._kill_tagged(tag)
            confirm._kill_pids([p for p in (confirm._driver_pid(pw),) if p])
        else:
            try:
                pw.stop()
            except Exception:
                pass
            wd["tick"] = None
            stop.set()
            if hard and wd["fail"]:
                stall_exit("render-hata:%s" % wd["label"])
    return endpoints

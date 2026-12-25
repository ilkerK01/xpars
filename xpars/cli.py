from __future__ import annotations

import argparse
import os
import random
import sys
import threading
import time
from urllib.parse import parse_qsl, urlsplit

from . import (adapt as payload_adapt, blind, burp, confirm, crawl, detect, dirscan,
               discover as discover_mod, domtaint, http, memguard, params as paramlib, passive, payloads, pulse, refine, render, report,
               runlog, scanner, scope, session as session_mod, state as state_mod, stored,
               waf)

_GREEN = "\033[92m"
_RED = "\033[91m"
_DIM = "\033[2m"
_RESET = "\033[0m"
_BOX = "╗╔╝╚═║"
BANNER_ART = (
    "██╗  ██╗██████╗  █████╗ ██████╗ ███████╗",
    "╚██╗██╔╝██╔══██╗██╔══██╗██╔══██╗██╔════╝",
    " ╚███╔╝ ██████╔╝███████║██████╔╝███████╗",
    " ██╔██╗ ██╔═══╝ ██╔══██║██╔══██╗╚════██║",
    "██╔╝ ██╗██║     ██║  ██║██║  ██║███████║",
    "╚═╝  ╚═╝╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝",
)


def _build_id():
    import hashlib
    d = os.path.dirname(__file__)
    h = hashlib.sha256()
    try:
        names = sorted(n for n in os.listdir(d) if n.endswith(".py"))
    except Exception:
        return "unknown"
    for name in names:
        try:
            with open(os.path.join(d, name), "rb") as f:
                h.update(f.read())
        except Exception:
            pass
    return h.hexdigest()[:12]


def _enable_vt():
    if os.name != "nt":
        return
    try:
        import ctypes
        k = ctypes.windll.kernel32
        k.SetConsoleMode(k.GetStdHandle(-11), 7)
    except Exception:
        pass


def _colorize(line):
    out = []
    for ch in line:
        if ch == "█":
            out.append(_GREEN + ch)
        elif ch in _BOX:
            out.append(_RED + ch)
        else:
            out.append(ch)
    out.append(_RESET)
    return "".join(out)


def banner():
    try:
        if not sys.stderr.isatty():
            return
    except Exception:
        return
    _enable_vt()
    lines = [""]
    for row in BANNER_ART:
        lines.append("   " + _colorize(row))
    lines.append("")
    lines.append("   " + _GREEN + "xpars" + _RESET + _DIM
                 + "  reflected / DOM XSS tarayici  v0.2.0" + _RESET)
    lines.append("   " + _RED + "yalnizca sahip oldugun ya da yetkili hedeflerde kullan"
                 + _RESET)
    lines.append("")
    try:
        sys.stderr.write("\n".join(lines) + "\n")
    except Exception:
        try:
            sys.stderr.write("\n   XPARS  reflected / DOM XSS tarayici  v0.2.0\n"
                             "   yalnizca yetkili hedeflerde kullan\n\n")
        except Exception:
            pass


def _crawl_progress(done, total, host):
    try:
        if not sys.stderr.isatty():
            if total <= 1 or done == total or done % 10 == 0:
                sys.stderr.write("[crawl] %d/%d %s\n" % (done, total, host))
                sys.stderr.flush()
            return
        sys.stderr.write("\r\033[2K[crawl] %d/%d %s" % (done, total, host))
        if done == total:
            sys.stderr.write("\n")
        sys.stderr.flush()
    except Exception:
        pass


def _scan_progress(done, total, found):
    try:
        if not sys.stderr.isatty():
            if total <= 1 or done == total or done % 25 == 0:
                sys.stderr.write("[tarama] %d/%d hedef, %d bulgu\n" % (done, total, found))
                sys.stderr.flush()
            return
        sys.stderr.write("\r\033[2K[tarama] %d/%d hedef, %d bulgu" % (done, total, found))
        if done == total:
            sys.stderr.write("\n")
        sys.stderr.flush()
    except Exception:
        pass


def _dedup_forms(forms):
    out = []
    seen = set()
    for f in forms:
        key = (f["action"], tuple(sorted(f["fields"])), tuple(sorted(f.get("files") or ())))
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


DISCOVER_LITE = 8
DISCOVER_SCRIPTS = 4
DISCOVER_SCRIPT_CACHE = 400


def build_parser():
    p = argparse.ArgumentParser(prog="xpars")
    p.add_argument("--get", action="store_true")
    p.add_argument("-u", "--url", dest="url")
    p.add_argument("--urls", dest="urls_file")
    p.add_argument("--payloads", dest="payloads_file")
    p.add_argument("--full-payloads", dest="full_payloads", action="store_true")
    p.add_argument("--shuffle", action="store_true")
    p.add_argument("--clear", action="store_true")
    p.add_argument("-t", "--threads", type=int, default=8)
    p.add_argument("--delay", type=float, default=0.0)
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--blind", dest="blind")
    p.add_argument("-H", "--header", action="append", dest="headers")
    p.add_argument("--cookie")
    p.add_argument("--user-agent", dest="user_agent")
    p.add_argument("--scope", dest="scope_allow")
    p.add_argument("--exclude", dest="scope_deny")
    p.add_argument("--proxy")
    p.add_argument("--data", dest="data")
    p.add_argument("--crlf", action="store_true")
    p.add_argument("--json", dest="json_body", action="store_true")
    p.add_argument("--evade", action="store_true")
    p.add_argument("--header-scan", dest="header_scan", action="store_true")
    p.add_argument("--fail-on-finding", dest="fail_on_finding", action="store_true")
    p.add_argument("--stored", action="store_true")
    p.add_argument("--stored-max", dest="stored_max", type=int, default=40,
                   help="stored modda en fazla enjeksiyon istegi (0 = sinirsiz)")
    p.add_argument("--path-scan", dest="path_scan", action="store_true")
    p.add_argument("--harvest", action="store_true")
    p.add_argument("--rps", type=float, default=0.0)
    p.add_argument("--max-rps", dest="max_rps", type=float, default=0.0)
    p.add_argument("--no-adapt", dest="adapt", action="store_false", default=True)
    p.add_argument("--no-family-order", dest="no_family_order", action="store_true",
                   default=False)
    p.add_argument("--no-post", dest="post", action="store_false", default=True)
    p.add_argument("--stealth", choices=["low", "medium", "high"], default=None)
    p.add_argument("--spray", dest="spray", action="store_true", default=True)
    p.add_argument("--no-spray", dest="spray", action="store_false")
    p.add_argument("--per-host-cap", dest="per_host_cap", type=int, default=60)
    p.add_argument("--multipart", action="store_true")
    p.add_argument("--json-data", dest="json_data", action="append")
    p.add_argument("--blind-url", dest="blind_url")
    p.add_argument("--blind-listen", dest="blind_listen")
    p.add_argument("--blind-wait", dest="blind_wait", type=float, default=0.0)
    p.add_argument("--graphql-url", dest="graphql_url")
    p.add_argument("--graphql-query", dest="graphql_query")
    p.add_argument("--graphql-vars", dest="graphql_vars")
    p.add_argument("--csti", action="store_true")
    p.add_argument("--brute-params", dest="brute_params", action="store_true")
    p.add_argument("--hpp", dest="hpp", action="store_true",
                   help="reflected bulunamayan parametreyi HTTP parametre kirliligi "
                        "(ayni ad iki kez) ile de dene: WAF/backend ayrismasi farkli ise yakalar")
    p.add_argument("--thorough", dest="thorough", action="store_true",
                   help="hicbir vektor kacmasin: path-scan + header-scan + cookie + csti + "
                        "crlf + hpp + gizli parametre kesfini birlikte acar (daha cok istek)")
    p.add_argument("--discover", dest="discover", action="store_true", default=True,
                   help="gizli parametre kesfi (VARSAYILAN ACIK; kapatmak icin --no-discover)")
    p.add_argument("--no-discover", dest="discover", action="store_false",
                   help="gizli parametre kesfini kapat (hassas/dusuk-yogunluk hedefte)")
    p.add_argument("--discover-full", dest="discover_full", action="store_true")
    p.add_argument("--param-wordlist", dest="param_wordlist")
    p.add_argument("--discover-chunk", dest="discover_chunk", type=int, default=None)
    p.add_argument("--discover-method", dest="discover_method", default="GET")
    p.add_argument("--discover-endpoints", dest="discover_endpoints", type=int, default=25)
    p.add_argument("--stop-on-confirm", dest="stop_on_confirm", action="store_true")
    p.add_argument("--crawl", nargs="?", const=1, type=int, default=None)
    p.add_argument("--auto", action="store_true")
    p.add_argument("--passive", action="store_true")
    p.add_argument("--passive-sources", dest="passive_sources")
    p.add_argument("--passive-keys", dest="passive_keys")
    p.add_argument("--dirscan", action="store_true")
    p.add_argument("--no-waf", dest="waf", action="store_false")
    p.add_argument("--subdomains", action="store_true")
    p.add_argument("--max-pages", dest="max_pages", type=int, default=60)
    p.add_argument("--render", action="store_true")
    p.add_argument("--render-pages", dest="render_pages", type=int, default=30,
                   help="host basina JS-render sayfa siniri")
    p.add_argument("--param-budget", dest="param_budget", type=int, default=None,
                   help="parametre basina en fazla payload istegi (vars. 600, --recall ile "
                        "sinirsiz; 0 = sinirsiz)")
    p.add_argument("--confirm-wait", dest="confirm_wait", type=int, default=2000,
                   help="DOM dogrulamada sayfa basina bekleme (ms)")
    p.add_argument("--taint-pages", dest="taint_pages", type=int, default=40,
                   help="host basina calisma aninda DOM izleme sayfa siniri (0 = sinirsiz)")
    p.add_argument("--dom-brute-cap", dest="dom_brute_cap", type=int, default=30,
                   help="statik DOM ipuclarindan kaba kuvvetle denenecek en fazla aday")
    p.add_argument("--state", dest="state_path",
                   help="tamamlanan isleri ve bulgulari JSONL olarak aninda yaz")
    p.add_argument("--resume", action="store_true",
                   help="--state dosyasindan devam et: biten isleri atla")
    p.add_argument("--endpoints", dest="endpoints")
    p.add_argument("--recall", action="store_true",
                   help="hicbir yansimayi kacirma modu: baglam tespiti payload denemesini "
                        "ve bulgu uretimini engellemez, FP artar")
    p.add_argument("--aggressive-dedup", dest="aggressive_dedup", action="store_true")
    p.add_argument("--no-dedup", dest="no_dedup", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--confirm", action="store_true",
                   help="tarayicida yurutup FP'siz dogrula (marker-atfi)")
    p.add_argument("--confirmed-only", dest="confirmed_only", action="store_true",
                   help="sadece tarayicida dogrulanan bulgulari raporla")
    p.add_argument("--confirm-timeout", dest="confirm_timeout", type=float, default=8.0)
    p.add_argument("--waf-retry-wait", dest="waf_retry_wait", type=float,
                   default=scanner.WAF_RETRY_WAIT,
                   help="taban istekte WAF engeline takilan parametreler tarama sonunda bu kadar "
                        "sn bekledikten sonra bir kez yeniden denenir (negatif: kapali)")
    p.add_argument("--stall-limit", dest="stall_limit", type=float, default=None,
                   help="tarayicida bir sayfa bu kadar sn ilerlemezse takildi sayilir "
                        "(vars. 60); --state ile surec 75 koduyla cikar, --resume atlayarak surer")
    p.add_argument("--stall-global", dest="stall_global", type=float, default=pulse.LIMIT,
                   help="--state ile: hangi asamada olursa olsun bu kadar sn hic ilerleme "
                        "(istek, sayfa, olay) yoksa yigin kaydedilir ve surec 75 ile cikar "
                        "(vars. %d; 0: kapali)" % pulse.LIMIT)
    p.add_argument("--browser-recycle", dest="browser_recycle", type=int,
                   default=confirm.RECYCLE_PAGES,
                   help="tarayici bellegi sismesin diye bu kadar sayfada bir kapatilip yeniden "
                        "acilir (0: kapali)")
    p.add_argument("--mem-limit", dest="mem_limit", type=float, default=memguard.LIMIT * 100,
                   help="sistem bellegi bu yuzdeyi gecince tarayici yeni sayfa acmaz, bellek "
                        "yuzde %d altina inene kadar bekler (vars. %d, 0: kapali)"
                        % (memguard.RESUME * 100, memguard.LIMIT * 100))
    p.add_argument("--no-confirm", dest="no_confirm", action="store_true")
    p.add_argument("--get-burp", dest="get_burp")
    p.add_argument("--post-burp", dest="post_burp")
    p.add_argument("--capture-session", dest="capture_session")
    p.add_argument("--session", dest="session")
    p.add_argument("--insecure", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="gonderilen her istegi ekrana yaz (stderr)")
    p.add_argument("--html", dest="html_output")
    p.add_argument("-o", "--output", dest="output")
    p.add_argument("--log", dest="logpath")
    p.add_argument("--run-dir", dest="run_dir",
                   help="kosu kayitlarinin kok klasoru (vars. ~/.xpars/runs); her kosu "
                        "kendi alt klasorune karar, istek, dogrulama, hata ve ozet yazar")
    p.add_argument("--no-runlog", dest="no_runlog", action="store_true",
                   help="kosu kaydi klasoru olusturma")
    p.add_argument("--detect", dest="detectpath", nargs="?", const="detect.txt",
                   default=None,
                   help="bulgu cikinca aninda detect dosyasina ekle (vars. detect.txt)")
    p.add_argument("--no-prefilter", dest="no_prefilter", action="store_true")
    p.add_argument("--version", action="version",
                   version="xpars 0.2.0 build " + _build_id())
    p.set_defaults(waf=True)
    return p


def _normalize(url):
    if not url.lower().startswith(("http://", "https://")):
        return "http://" + url
    return url


def _load_urls(args):
    out = []
    if args.url:
        out.append(args.url)
    if args.urls_file:
        if args.urls_file == "-":
            out += [line.strip() for line in sys.stdin if line.strip()]
        else:
            with open(args.urls_file, encoding="utf-8", errors="replace") as f:
                out += [line.strip() for line in f if line.strip()]
    return [_normalize(u) for u in out]


def _isatty():
    try:
        return bool(sys.stderr.isatty())
    except Exception:
        return False


def _confirm_decision(args, available, is_tty):
    if getattr(args, "no_confirm", False):
        return False
    if args.confirm or args.verify:
        return True
    return bool(available)


_INTERRUPTED = False


def _header_dict(items):
    out = {}
    for hv in items or []:
        if ":" in hv:
            hk, hvv = hv.split(":", 1)
            out[hk.strip()] = hvv.strip()
    return out


def _safe_stdout():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass


STALL_EXIT_CODE = 75
STALL_EXIT_GRACE = 45.0
REPORT_EVERY = 300.0


def _stall_exit_fn(st):
    def fn(label):
        last = threading.Timer(STALL_EXIT_GRACE, os._exit, (STALL_EXIT_CODE,))
        last.daemon = True
        last.start()
        pulse.stop()
        try:
            import faulthandler
            d = getattr(runlog.get(), "path", None)
            if d:
                with open(os.path.join(d, "takilma-yigini.txt"), "a", encoding="utf-8") as fh:
                    fh.write("sayfa: %s\n" % label)
                    fh.flush()
                    faulthandler.dump_traceback(file=fh, all_threads=True)
                    fh.flush()
                    for stack in confirm.user_stacks():
                        fh.write("bekleyen cagri:\n%s\n" % stack)
        except Exception:
            pass
        kids = confirm._child_pids()
        try:
            sys.stderr.write("\n[dogrulama] tarayici takildi (%s); surec %d koduyla cikiyor, "
                             "--resume ile ayni komut kaldigi yerden surer (takilan is sonda bir kez "
                             "yeniden denenir)\n"
                             % (label, STALL_EXIT_CODE))
            sys.stderr.flush()
            sys.stdout.flush()
        except Exception:
            pass
        try:
            runlog.stop("takildi-yeniden-baslatilacak")
        except Exception:
            pass
        if st is not None:
            try:
                st.close()
            except Exception:
                pass
        confirm._kill_pids(kids)
        os._exit(STALL_EXIT_CODE)
    return fn


def _start_pulse(args, st):
    if not args.state_path:
        return
    d = getattr(runlog.get(), "path", None)
    pulse.start(args.stall_global, _stall_exit_fn(st),
                os.path.join(d, "takilma-yigini.txt") if d else None)


def _start_runlog(args, argv, label):
    if args.no_runlog or (os.environ.get(runlog.ENV_OFF) and not args.run_dir):
        return
    try:
        rl = runlog.start(args.run_dir or runlog.default_root(),
                          sys.argv[1:] if argv is None else argv, label)
    except Exception as exc:
        sys.stderr.write("[uyari] kosu kaydi acilamadi: %s\n" % type(exc).__name__)
        return
    rl.tee()
    print("[kayit] %s" % rl.path)


def _detect_key(f):
    return "%s %s param=%s ctx=%s " % (f.get("method", ""), f.get("url", ""),
                                        f.get("param", ""), f.get("context", ""))


def _detect_pending(path, findings, seen):
    out = []
    old = None
    for f in findings:
        key = (f.get("method"), f.get("url"), f.get("param"), f.get("context"))
        if key in seen:
            continue
        seen.add(key)
        if old is None:
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    old = fh.read()
            except Exception:
                old = ""
        if _detect_key(f) in old:
            continue
        out.append(f)
    return out


def main(argv=None):
    status = "coktu"
    confirm.bind_children()
    try:
        code = _main(argv)
        rl = runlog.get()
        status = getattr(rl, "status_hint", None) or ("kesildi" if _INTERRUPTED
                                                       else "tamamlandi")
        return code
    except KeyboardInterrupt:
        status = "kesildi (Ctrl+C)"
        raise
    except BaseException as exc:
        if not isinstance(exc, SystemExit):
            runlog.get().error("cokme", exc)
        raise
    finally:
        pulse.stop()
        rl = runlog.get()
        if rl.active:
            path = rl.path
            runlog.stop(status, getattr(rl, "summary", None))
            try:
                sys.stderr.write("[kayit] ozet: %s\n" % os.path.join(path, "ozet.md"))
            except Exception:
                pass


def _main(argv=None):
    global _INTERRUPTED
    _INTERRUPTED = False
    _safe_stdout()
    args = build_parser().parse_args(argv)
    if args.thorough:
        args.path_scan = True
        args.header_scan = True
        args.csti = True
        args.crlf = True
        args.hpp = True
        args.discover = True
    memguard.LIMIT = max(0.0, min(args.mem_limit, 100.0)) / 100.0
    confirm.READ_ONLY = not args.post
    if args.clear:
        print("\033[2J\033[H", end="")
    banner()
    if args.capture_session:
        out = args.session or "xpars-session.json"
        if not session_mod.available():
            print("[oturum] Playwright kurulu degil. Kurulum: py -3.11 -m pip "
                  "install playwright && py -3.11 -m playwright install chromium")
            return 2
        res = session_mod.capture(args.capture_session, out)
        if res.get("ok"):
            print("[oturum] kaydedildi -> %s (%d cookie, %d origin, header: %s)" % (
                out, res["cookies"], res["origins"],
                ", ".join(res["headers"]) or "yok"))
            return 0
        print("[oturum] yakalanamadi: %s" % res.get("reason"))
        return 1
    urls = _load_urls(args)
    if not urls:
        print("hedef yok: -u <url> ya da --urls <dosya> ver")
        return 2
    sc = scope.Scope(
        allow=(args.scope_allow.split(",") if args.scope_allow else None),
        deny=(args.scope_deny.split(",") if args.scope_deny else None))
    permitted = [u for u in urls if sc.permitted(u)]
    for u in urls:
        if u not in permitted:
            print("[atlandi] %s -> %s" % (u, sc.reason(u)))
    if not permitted:
        print("izinli hedef yok (kapsam disi)")
        return 2
    _start_runlog(args, argv, refine.host(permitted[0]) if permitted else "")
    _start_pulse(args, None)
    if args.shuffle:
        random.shuffle(permitted)
    session_state = None
    s_cookies = []
    if args.session:
        try:
            s_cookies, s_headers, session_state = session_mod.load(args.session)
        except Exception as exc:
            print("[oturum] yuklenemedi: %s" % type(exc).__name__)
            s_cookies, s_headers, session_state = [], {}, None
        if s_headers:
            args.headers = (args.headers or []) + ["%s: %s" % (k, v)
                                                   for k, v in s_headers.items()]
        print("[oturum] %s -> %d cookie, %d header" % (
            args.session, len(s_cookies), len(s_headers)))
    stealth = http.stealth_profile(args.stealth)
    client = http.Client(timeout=args.timeout,
                         delay=args.delay or stealth["delay"],
                         headers=args.headers, cookie=args.cookie,
                         user_agent=args.user_agent, proxy=args.proxy,
                         verify=not args.insecure,
                         rps=args.rps or stealth["rps"],
                         jitter=stealth["jitter"],
                         verbose=args.verbose, logpath=args.logpath,
                         cookies=s_cookies, max_rps=args.max_rps,
                         adapt=args.adapt)
    mode = "subdomains" if args.subdomains else "strict"
    post_forms = []
    if (args.auto or args.passive) and not args.scope_allow:
        hosts = sorted({refine.host(u) for u in permitted})
        allow = (sorted({refine.registered_domain(h) for h in hosts})
                 if args.subdomains else hosts)
        sc = scope.Scope(allow=allow,
                         deny=(args.scope_deny.split(",") if args.scope_deny else None))
    all_endpoints = list(permitted)
    hash_routes = []
    disc_cache = (args.state_path + ".kesif.json") if args.state_path else None
    render_journal = (args.state_path + ".render.jsonl") if args.state_path else None
    crawl_cache = (args.state_path + ".kesif-crawl.json") if args.state_path else None
    if not args.resume:
        for pth in (render_journal, crawl_cache):
            if pth and os.path.exists(pth):
                try:
                    os.remove(pth)
                except OSError:
                    pass
    cached = None
    if disc_cache and args.resume and os.path.exists(disc_cache) and \
            (args.auto or args.crawl is not None or args.passive):
        try:
            import json as _json
            with open(disc_cache, encoding="utf-8") as fh:
                cached = _json.load(fh)
        except Exception:
            cached = None
    if cached is not None:
        full = list(cached.get("full") or [])
        targets = list(cached.get("targets") or [])
        all_endpoints = full
        post_forms = list(cached.get("post_forms") or [])
        hash_routes = list(cached.get("hash_routes") or [])
        print("[devam] kesif onbellekten yuklendi: %d uc, %d parametreli hedef, %d POST form"
              % (len(full), len(targets), len(post_forms)))
    elif args.auto or args.crawl is not None or args.passive:
        collected = []
        pre = None
        if crawl_cache and args.resume and args.render and os.path.exists(crawl_cache):
            try:
                import json as _json
                with open(crawl_cache, encoding="utf-8") as fh:
                    pre = _json.load(fh)
                collected = list(pre.get("collected") or [])
                post_forms = list(pre.get("post_forms") or [])
                hash_routes = list(pre.get("hash_routes") or [])
                print("[devam] crawl onbellekten yuklendi: %d uc, render surdurulecek"
                      % len(collected))
            except Exception as exc:
                runlog.get().error("crawl-onbellek", exc)
                pre = None
                collected = []
        if pre is None and args.passive:
            if args.passive_sources:
                psources = [s.strip() for s in args.passive_sources.split(",") if s.strip()]
            else:
                psources = ["wayback", "urlscan", "otx"]
                if args.subdomains:
                    psources += ["crtsh", "hackertarget", "certspotter", "threatminer"]
            pkeys = passive.load_keys(args.passive_keys) if args.passive_keys else {}
            if pkeys and args.subdomains:
                for ks in passive.KEY_SOURCES:
                    if ks in pkeys and ks not in psources:
                        psources.append(ks)
            for d in sorted({refine.host(u) for u in permitted}):
                found = passive.gather(d, subdomains=args.subdomains, sources=psources,
                                       keys=pkeys)
                collected += found
                print("[pasif] %s (%s) -> %d url" % (d, ",".join(psources), len(found)))
        if pre is None and (args.auto or args.crawl is not None):
            depth = args.crawl if args.crawl is not None else (2 if args.auto else 1)
            try:
                collected += crawl.discover(client, permitted, sc, depth=depth,
                                            max_pages=args.max_pages, threads=args.threads,
                                            mode=mode, forms_out=post_forms,
                                            routes_out=hash_routes,
                                            on_progress=(None if args.verbose
                                                         else _crawl_progress))
            except Exception as exc:
                sys.stderr.write("[uyari] crawl hatasi, tohumlarla devam: %s\n"
                                 % type(exc).__name__)
                collected += list(permitted)
        if pre is None and crawl_cache and args.render:
            try:
                import json as _json
                with open(crawl_cache, "w", encoding="utf-8") as fh:
                    _json.dump({"collected": collected, "post_forms": post_forms,
                                "hash_routes": hash_routes}, fh, default=str)
            except Exception as exc:
                runlog.get().error("crawl-onbellek", exc)
        if args.render and render.available():
            try:
                n_hosts = max(1, len({refine.host(u) for u in permitted}))
                rendpoints = render.render_crawl(permitted, sc, mode=mode,
                                                 timeout=args.timeout,
                                                 max_pages=args.render_pages * n_hosts,
                                                 per_host=args.render_pages,
                                                 forms_out=post_forms,
                                                 on_progress=(None if args.verbose
                                                              else _crawl_progress),
                                                 user_agent=args.user_agent or http.DEFAULT_UA,
                                                 headers=_header_dict(args.headers),
                                                 rps=args.rps or stealth["rps"],
                                                 stall_limit=args.stall_limit,
                                                 stall_exit=_stall_exit_fn(None),
                                                 journal=render_journal,
                                                 recycle=args.browser_recycle)
                collected += list(rendpoints)
                print("[render] %d JS-render uc" % len(rendpoints))
            except Exception as exc:
                sys.stderr.write("[uyari] render crawl hatasi: %s\n"
                                 % type(exc).__name__)
        elif args.render:
            sys.stderr.write("[uyari] --render icin playwright yok, atlandi\n")
        collected = [u for u in collected if sc.permitted(u)]
        full = refine.refine(collected, params_only=False,
                             dedup=not args.no_dedup, collapse_numbers=args.aggressive_dedup)
        targets = refine.refine(collected, params_only=True,
                               dedup=not args.no_dedup, collapse_numbers=args.aggressive_dedup)
        all_endpoints = full
        post_forms = _dedup_forms(post_forms)
        if args.urls_file or args.url:
            have = set(targets)
            kept = [u for u in permitted if u not in have]
            if kept:
                targets = list(targets) + kept
                print("[kesif] listedeki %d adres gezginin sinirindan bagimsiz hedefte tutuldu"
                      % len(kept))
        print("[kesif] %d ham uc -> %d temiz -> %d parametreli hedef, %d POST form"
              % (len(collected), len(full), len(targets), len(post_forms)))
        if disc_cache:
            try:
                import json as _json
                with open(disc_cache, "w", encoding="utf-8") as fh:
                    _json.dump({"full": list(full), "targets": list(targets),
                                "post_forms": post_forms, "hash_routes": hash_routes},
                               fh, default=str)
            except Exception as exc:
                runlog.get().error("kesif-onbellek", exc)
        if args.endpoints:
            with open(args.endpoints, "w", encoding="utf-8") as f:
                f.write("\n".join(full))
            print("[endpoints] %s" % args.endpoints)
    else:
        targets = permitted
    if args.dirscan:
        hits = []
        seen_d = set()
        for u in permitted:
            r = dirscan.root(u)
            if not r or not sc.permitted(r):
                continue
            for h in dirscan.scan(client, r):
                if h["url"] not in seen_d and sc.permitted(h["url"]):
                    seen_d.add(h["url"])
                    hits.append(h["url"])
        if hits:
            targets = list(targets) + hits
            all_endpoints = list(all_endpoints) + hits
            print("[dirscan] %d yol bulundu" % len(hits))
    json_forms = []
    if args.data:
        fields = [k for k, _ in parse_qsl(args.data, keep_blank_values=True)]
        if fields:
            for u in permitted:
                if args.json_body:
                    json_forms.append({"action": u, "fields": fields})
                else:
                    post_forms.append({"action": u, "fields": fields})
    json_templates = []
    if args.json_data:
        import json as _json
        for raw in args.json_data:
            try:
                tpl = _json.loads(raw)
            except Exception:
                print("[json-data] gecersiz JSON atlandi")
                continue
            for u in permitted:
                json_templates.append({"action": u, "template": tpl})
    graphql = None
    if args.graphql_query:
        gurl = args.graphql_url or (permitted[0] if permitted else None)
        gvars = {}
        if args.graphql_vars:
            import json as _jsonql
            try:
                gvars = _jsonql.loads(args.graphql_vars)
            except Exception:
                print("[graphql] gecersiz --graphql-vars JSON, bos kullanildi")
                gvars = {}
        if gurl:
            graphql = {"url": gurl, "query": args.graphql_query, "variables": gvars}
    if args.brute_params:
        bruted = []
        for u in all_endpoints:
            if "?" not in u and sc.permitted(u):
                bruted += paramlib.brute_candidates(u)
        if bruted:
            targets = list(targets) + bruted
            print("[brute] %d param-adayi uc eklendi" % len(bruted))
    discovered = []
    disc_param_cache = (args.state_path + ".discover.json") if args.state_path else None
    if not args.resume and disc_param_cache and os.path.exists(disc_param_cache):
        try:
            os.remove(disc_param_cache)
        except OSError:
            pass
    if args.discover:
        import json as _jsond
        loaded = False
        if disc_param_cache and args.resume and os.path.exists(disc_param_cache):
            try:
                with open(disc_param_cache, encoding="utf-8") as _fh:
                    _dc = _jsond.load(_fh)
                discovered = _dc.get("discovered") or []
                for _u in _dc.get("added_targets") or []:
                    if _u not in targets:
                        targets = list(targets) + [_u]
                _ap = _dc.get("added_posts") or []
                if _ap:
                    post_forms += _ap
                    post_forms = _dedup_forms(post_forms)
                loaded = True
                print("[devam] gizli parametre kesfi onbellekten: %d uc" % len(discovered))
            except Exception:
                loaded = False
        if not loaded:
            if args.param_wordlist:
                wl = discover_mod.load_wordlist(args.param_wordlist)
            elif args.discover_full:
                wl = discover_mod.bundled()
            else:
                wl = discover_mod.DEFAULT_PARAMS
            dmethod = "POST" if (args.discover_method or "").upper() == "POST" else "GET"
            print("[kesif-param] %d parametre adi, yontem %s" % (len(wl), dmethod))
            sample = []
            lite = set()
            seen_paths = set()
            per_host_n = {}
            pool = list(targets) + list(permitted)
            keyed = {(refine.host(u), refine.safe_split(u).path)
                     for u in pool if paramlib.injectable(u)}
            bare = [u for u in pool
                    if (refine.host(u), refine.safe_split(u).path) not in keyed]
            bare_set = set(bare)
            for u in bare + [u for u in pool if u not in bare_set]:
                if not sc.permitted(u):
                    continue
                pkey = (refine.host(u), refine.safe_split(u).path)
                if pkey in seen_paths:
                    continue
                if args.discover_endpoints and per_host_n.get(pkey[0], 0) >= args.discover_endpoints:
                    if per_host_n.get(pkey[0], 0) < args.discover_endpoints * DISCOVER_LITE:
                        seen_paths.add(pkey)
                        per_host_n[pkey[0]] = per_host_n.get(pkey[0], 0) + 1
                        lite.add(u)
                        sample.append(u)
                    continue
                seen_paths.add(pkey)
                per_host_n[pkey[0]] = per_host_n.get(pkey[0], 0) + 1
                sample.append(u)
            added_targets = []
            added_posts = []
            js_names = {}
            for u in sample:
                wl_u = wl
                mined = []
                fixed = {}
                try:
                    page_text = client.get(u).text
                    mined = domtaint.mine_param_names(page_text)
                    for js_u in detect.script_srcs(page_text)[:DISCOVER_SCRIPTS]:
                        js_abs = refine.safe_join(u, js_u)
                        if not js_abs or refine.host(js_abs) != refine.host(u):
                            continue
                        if js_abs not in js_names:
                            if len(js_names) >= DISCOVER_SCRIPT_CACHE:
                                continue
                            try:
                                js_names[js_abs] = domtaint.mine_param_names(
                                    client.get(js_abs).text[:400000], limit=30)
                            except Exception:
                                js_names[js_abs] = []
                        for jn in js_names[js_abs]:
                            if jn not in mined:
                                mined.append(jn)
                    fixed = domtaint.mine_param_values(page_text)[1]
                    hints = domtaint.mine_comment_hints(page_text)
                    have = set(paramlib.injectable(u))
                    hint_u = u
                    for hk, hv in hints.items():
                        if hk not in have:
                            hint_u = paramlib.add_param(hint_u, hk, hv)
                    if hint_u != u and have and dmethod == "GET":
                        targets = list(targets) + [hint_u]
                        added_targets.append(hint_u)
                        print("[kesif-param] %s -> yorumdaki ipucu ile yeniden taranacak: %s"
                              % (u, ", ".join("%s=%s" % kv for kv in hints.items())))
                    if mined:
                        wl_u = mined + [w for w in wl if w not in set(mined)]
                except Exception:
                    pass
                if u in lite:
                    if not mined:
                        continue
                    wl_u = mined
                try:
                    found = discover_mod.discover(client, u, method=dmethod,
                                                  wordlist=wl_u, chunk=args.discover_chunk)
                except Exception:
                    found = []
                if fixed and dmethod == "GET":
                    rest = [n for n in mined if n not in found and n not in fixed]
                    base2 = u
                    for fk, fv in fixed.items():
                        if fk not in found:
                            base2 = paramlib.add_param(base2, fk, fv)
                    if rest and base2 != u:
                        try:
                            found2 = discover_mod.discover(client, base2, method="GET",
                                                           wordlist=rest)
                        except Exception:
                            found2 = []
                        if found2:
                            newu = base2
                            for name in found2:
                                newu = paramlib.add_param(newu, name, "1")
                            targets = list(targets) + [newu]
                            added_targets.append(newu)
                            discovered.append({"url": base2, "method": "GET", "params": found2})
                            print("[kesif-param] %s -> %d bagimli parametre: %s"
                                  % (base2, len(found2), ", ".join(found2)))
                if found:
                    discovered.append({"url": u, "method": dmethod, "params": found})
                    print("[kesif-param] %s -> %d gizli parametre: %s"
                          % (u, len(found), ", ".join(found)))
                    if dmethod == "POST":
                        pf = {"action": u, "fields": found}
                        post_forms.append(pf)
                        added_posts.append(pf)
                    else:
                        newu = u
                        for name in found:
                            newu = paramlib.add_param(newu, name, "1")
                        targets = list(targets) + [newu]
                        added_targets.append(newu)
            if not discovered:
                print("[kesif-param] gizli parametre bulunamadi")
            post_forms = _dedup_forms(post_forms)
            if disc_param_cache:
                try:
                    with open(disc_param_cache, "w", encoding="utf-8") as _fh:
                        _jsond.dump({"discovered": discovered,
                                     "added_targets": added_targets,
                                     "added_posts": added_posts}, _fh)
                except Exception:
                    pass
    if args.get_burp:
        bg = burp.load_folder(args.get_burp, only_method="GET")
        added = [t["url"] for t in bg if t["kind"] == "get" and sc.permitted(t["url"])]
        if added:
            targets = list(targets) + added
            print("[get-burp] %d GET istegi yuklendi" % len(added))
    if args.post_burp:
        bp = burp.load_folder(args.post_burp, only_method="POST")
        n = 0
        for t in bp:
            if not sc.permitted(t["action"]):
                continue
            if t["kind"] == "json":
                json_templates.append({"action": t["action"], "template": t["template"]})
                n += 1
            elif t["kind"] == "post":
                post_forms.append({"action": t["action"], "fields": t["fields"],
                                   "values": t.get("values")})
                n += 1
        post_forms = _dedup_forms(post_forms)
        if n:
            print("[post-burp] %d POST istegi yuklendi" % n)
    harvest_result = None
    if args.harvest:
        hsrc = (list(all_endpoints)
                if (args.auto or args.crawl is not None or args.passive)
                else list(permitted))
        try:
            harvest_result, hinject = scanner.harvest_collect(client, hsrc, sc.permitted)
        except Exception:
            harvest_result, hinject = None, []
        tset = set(targets)
        newh = [u for u in hinject if u not in tset]
        if newh:
            targets = list(targets) + newh
        print("[hasat] %d parametreli uc toplandi, %d yeni hedef taramaya eklendi"
              % (len(hinject), len(newh)))
    if not args.post and (post_forms or json_forms):
        print("[no-post] %d POST ve %d JSON form taranmayacak"
              % (len(post_forms), len(json_forms)))
        post_forms = []
        json_forms = []
    if not targets and not post_forms and not json_forms and not json_templates \
            and not graphql and not args.header_scan:
        print("test edilecek hedef yok (domain icin --auto, POST icin --data ekle)")
        return 1
    if args.recall:
        args.evade = True
        if args.confirmed_only:
            args.confirmed_only = False
            print("[recall] --confirmed-only kapatildi: recall hicbir adayi elemez")
    if args.full_payloads or args.recall:
        payload_list = payloads.load_full()
        print("[payload] tam liste: %d payload" % len(payload_list))
    else:
        payload_list = payloads.load(args.payloads_file)
    if args.recall:
        print("[recall] kacirma-yok modu acik: FP beklenir; --confirm + --render "
              "ile dogrulama onerilir")
    if args.auto or args.crawl is not None or args.passive:
        dom_list = list(all_endpoints)
        seen_routes = set()
        for r in hash_routes:
            if r not in seen_routes and sc.permitted(r):
                seen_routes.add(r)
                dom_list.append(r)
        if args.header_scan or args.path_scan:
            get_scan_list = list(all_endpoints)
            _have = set(get_scan_list)
            for _t in targets:
                if _t not in _have:
                    _have.add(_t)
                    get_scan_list.append(_t)
        else:
            get_scan_list = list(targets)
    else:
        dom_list = list(targets)
        get_scan_list = list(targets)
    detect_seen = set()

    def _flush_detect(findings):
        if not args.detectpath:
            return
        new_lines = []
        for f in _detect_pending(args.detectpath, findings, detect_seen):
            ts = time.strftime("%H:%M:%S")
            sev = str(f.get("severity", "")).upper()
            vrf = "verified" if f.get("verified") else "reflected"
            pay = (f.get("payload") or "").replace("\n", " ").replace("\r", " ")
            new_lines.append(
                "[%s] %s %s %s %s param=%s ctx=%s conf=%s payload=%s" % (
                    ts, sev, vrf, f.get("method", ""), f.get("url", ""),
                    f.get("param", ""), f.get("context", ""),
                    f.get("confidence", ""), pay))
        if not new_lines:
            return
        try:
            with open(args.detectpath, "a", encoding="utf-8") as f:
                f.write("\n".join(new_lines) + "\n")
                f.flush()
        except Exception:
            pass

    def _detect_line(f, mark):
        ts = time.strftime("%H:%M:%S")
        sev = str(f.get("severity", "")).upper()
        pay = (f.get("payload") or "").replace("\n", " ").replace("\r", " ")
        return "[%s] %s%s %s %s param=%s ctx=%s conf=%s payload=%s" % (
            ts, mark, sev, f.get("method", ""), f.get("url", ""),
            f.get("param", ""), f.get("context", ""),
            f.get("confidence", ""), pay)

    def _merge_lines(path, keys, new_lines):
        old = []
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                old = [ln.rstrip("\n") for ln in fh if ln.strip()]
        except Exception:
            old = []
        keep = [ln for ln in old if not any(k in ln for k in keys)]
        lines = keep + new_lines
        try:
            with open(path, "w", encoding="utf-8") as fh:
                if lines:
                    fh.write("\n".join(lines) + "\n")
        except Exception:
            pass

    def _detect_split(findings):
        if not args.detectpath:
            return None
        root, ext = os.path.splitext(args.detectpath)
        conf_path = root + "-confirmed" + (ext or ".txt")
        unv = [f for f in findings if not f.get("verified")]
        ver = [f for f in findings if f.get("verified")]
        keys = [_detect_key(f) for f in findings]
        _merge_lines(args.detectpath, keys, [_detect_line(f, "") for f in unv])
        if ver or os.path.exists(conf_path):
            _merge_lines(conf_path, keys, [_detect_line(f, "\u2713 ") for f in ver])
        return conf_path, len(unv), len(ver)

    def _flush_report(res):
        findings = scanner.dedup_findings(res.get("findings", []))
        _flush_detect(findings)
        if not args.output and not args.html_output:
            return
        snap = dict(res)
        snap["findings"] = findings
        if args.output:
            try:
                with open(args.output, "w", encoding="utf-8") as f:
                    f.write(report.to_json(snap))
            except Exception:
                pass
        if args.html_output:
            try:
                tgt = permitted[0] if permitted else "scan"
                with open(args.html_output, "w", encoding="utf-8") as f:
                    f.write(report.to_html(snap, tgt))
            except Exception:
                pass

    if args.per_host_cap and args.per_host_cap > 0 and not args.recall:
        before = len(get_scan_list) + len(dom_list)
        get_scan_list = scanner.cap_per_host(get_scan_list, args.per_host_cap)
        dom_list = scanner.cap_per_host(dom_list, args.per_host_cap)
        dropped = before - (len(get_scan_list) + len(dom_list))
        if dropped > 0:
            print("[kapsam] UYARI: --per-host-cap %d ile %d hedef tarama disi kaldi "
                  "(hepsi icin --recall ya da --per-host-cap 0)"
                  % (args.per_host_cap, dropped))
    if args.spray:
        get_scan_list = scanner.spray_order(get_scan_list)
        dom_list = scanner.spray_order(dom_list)
    scanner.PARAM_BUDGET = (None if args.param_budget is None
                            else max(0, args.param_budget))
    st = None
    if args.state_path:
        try:
            st = state_mod.State(args.state_path, resume=args.resume)
            if args.resume:
                print("[devam] %d is atlanacak, %d bulgu yuklendi (%s)"
                      % (len(st.done), len(st.findings), args.state_path))
                if st.compacted:
                    print("[devam] durum dosyasi sikistirildi: %d -> %d DOM ipucu, %.1f -> %.1f MB "
                          "(eski kopya %s.eski)"
                          % (st.compacted[0], st.compacted[1], st.compacted[2] / 1e6,
                             st.compacted[3] / 1e6, args.state_path))
                for k in st.stalled:
                    if k in st.retry:
                        print("[devam] onceki kosuda tarayici takildi, sonda bir kez yeniden "
                              "denenecek: %s" % k)
                    else:
                        print("[devam] tarayici bu iste iki kez takildi, atlaniyor: %s" % k)
                    runlog.get().event("takildi-atlandi", u=str(k),
                                       yeniden=bool(k in st.retry))
        except Exception as exc:
            sys.stderr.write("[uyari] durum dosyasi acilamadi: %s\n" % type(exc).__name__)
            st = None
    if st is not None:
        _start_pulse(args, st)
    payload_adapt.ENABLED = not args.no_family_order
    if payload_adapt.ENABLED and args.state_path:
        n_led = payload_adapt.bind(args.state_path + ".defter.json", resume=args.resume)
        if n_led:
            print("[devam] payload defteri yuklendi: %d aile kaydi" % n_led)
    result = scanner.scan(client, get_scan_list, threads=args.threads,
                          payloads_list=payload_list, blind=args.blind,
                          post_forms=post_forms, crlf=args.crlf,
                          stop_on_confirm=args.stop_on_confirm, evade=args.evade,
                          header_scan=args.header_scan, json_forms=json_forms,
                          path_scan=args.path_scan, multipart=args.multipart,
                          json_templates=json_templates, csti=args.csti,
                          graphql=graphql, dom_urls=dom_list,
                          prefilter=not args.no_prefilter, on_update=_flush_report,
                          on_progress=(None if args.verbose else _scan_progress),
                          do_harvest=False, recall=args.recall, state=st,
                          waf_retry_wait=(None if args.waf_retry_wait < 0
                                          else args.waf_retry_wait),
                          hpp=args.hpp)
    payload_adapt.save()
    for _lh, _ld in payload_adapt.snapshot().items():
        _blk = sum(v["block"] for v in _ld.values())
        if not _blk:
            continue
        _won = sorted((f for f, v in _ld.items() if v["land"]),
                      key=lambda f: -_ld[f]["land"])
        runlog.get().event("defter", h=_lh, engel=_blk,
                           gecen=[f for f, v in _ld.items() if v["pass"] and not v["block"]][:12],
                           olu=[f for f, v in _ld.items() if v["block"] and not v["pass"]][:12],
                           calisan=_won[:6])
    for _lh in payload_adapt.learned_hosts():
        _rules = payload_adapt.rules(_lh)
        if _rules:
            runlog.get().event("waf-kural", h=_lh, kural=_rules)
    interrupted = result.get("interrupted")
    aborted = False
    confirm_broken = False
    if interrupted:
        _INTERRUPTED = True
    cov = result.get("coverage") or {}
    if cov:
        print("[kapsam] %d GET hedef, %d ag hatasi, %d http>=400, %d engelli (WAF ya da kapali), "
              "%d isci hatasi"
              % (cov.get("get_targets", 0), cov.get("net_fail", 0),
                 cov.get("http_error", 0), cov.get("waf_blocked", 0),
                 cov.get("worker_error", 0)))
        if cov.get("net_given_up"):
            print("[kapsam] %d hedef ag acikken %d ayri kosuda ag hatasi verdi, bir daha "
                  "denenmeyecek" % (cov["net_given_up"], state_mod.NET_FAIL_MAX))
        if cov.get("waf_retry"):
            print("[kapsam] engelli %d parametre beklemeden sonra yeniden denendi, "
                  "%d hala engelli" % (cov["waf_retry"], cov.get("waf_retry_still", 0)))
        gt = cov.get("get_targets", 0)
        if gt and (cov.get("net_fail", 0) + cov.get("worker_error", 0)) >= gt:
            print("[kapsam] UYARI: hedeflerin tamami hata verdi, tarama guvenilir DEGIL")
        pb = sum(1 for f in result.get("findings", []) if f.get("probe_blocked"))
        if pb:
            print("[kapsam] UYARI: %d parametrede payload WAF'a takildi, o parametreler "
                  "dogrulanamadi (recall ya da --evade dene)" % pb)
        be = sum(1 for f in result.get("findings", []) if f.get("budget_exhausted"))
        if be:
            print("[kapsam] UYARI: %d parametrede payload butcesi doldu, kalan payloadlar "
                  "denenmedi (--param-budget 0 = sinirsiz)" % be)
    if args.header_scan and not targets and not interrupted:
        extra = []
        for u in permitted:
            extra += scanner.scan_headers(client, u, payload_list, args.evade,
                                          recall=args.recall)
        result["findings"] = scanner.dedup_findings(result["findings"] + extra)
    if args.stored and not interrupted:
        if args.auto or args.crawl is not None or args.passive:
            pages = list(all_endpoints)
        else:
            pages = list(permitted)
        pages = [p for p in pages if sc.permitted(p)]
        get_targets = [t for t in targets if sc.permitted(t)]
        print("[stored] UYARI: form gonderimi hedefte kayit/e-posta olusturabilir; en fazla "
              "%s enjeksiyon (--stored-max)" % (args.stored_max or "sinirsiz"))
        sfinds, ssent = stored.run(client, get_targets, post_forms, pages,
                                   json_forms=json_forms, max_inject=args.stored_max)
        if sfinds:
            result["findings"] = scanner.dedup_findings(result["findings"] + sfinds)
            print("[stored] %d kalici bulgu, %d enjeksiyon, %d sayfa"
                  % (len(sfinds), len(ssent), len(pages)))
        else:
            print("[stored] kalici yansima yok (%d enjeksiyon, %d sayfa)"
                  % (len(ssent), len(pages)))
    if (args.blind_url or args.blind_listen) and not interrupted:
        header_urls = list(permitted) if args.header_scan else []
        bres = blind.run(client, callback=args.blind_url, get_targets=list(targets),
                         forms=post_forms, header_urls=header_urls,
                         listen=args.blind_listen, wait=args.blind_wait)
        result["blind"] = bres
        print("[blind] callback %s, %d enjeksiyon, %d geri-arama, %d dogrulanan"
              % (bres.get("callback"), len(bres.get("log", [])),
                 len(bres.get("hits", [])), len(bres.get("confirmed", []))))
    result["discovered"] = discovered
    if args.harvest and harvest_result is not None:
        result["harvest"] = harvest_result
    if args.harvest:
        hv = result.get("harvest") or {}
        cnd = hv.get("candidates", {})
        print("[hasat] %d sir, aday uc LFI:%d RCE:%d SQLi:%d XSS:%d, %d endpoint"
              % (len(hv.get("secrets", [])), len(cnd.get("lfi", [])),
                 len(cnd.get("rce", [])), len(cnd.get("sqli", [])),
                 len(cnd.get("xss", [])), len(hv.get("endpoints", []))))
    result["wafs"] = []
    if args.waf and not interrupted and st is not None and st.wafs is not None:
        result["wafs"] = [dict(w) for w in st.wafs if isinstance(w, dict)]
        print("[devam] WAF/CSP yoklamasi onceki kosudan alindi (%d host)" % len(result["wafs"]))
    elif args.waf and not interrupted:
        seen_hosts = set()
        for u in permitted:
            h = refine.host(u)
            if h and h not in seen_hosts:
                seen_hosts.add(h)
                fp = waf.fingerprint_host(client, u)
                result["wafs"].append({"host": h, "detected": fp["wafs"],
                                       "blocked": fp["blocked"],
                                       "csp": fp.get("csp", {})})
        if st is not None:
            try:
                st.mark_wafs(result["wafs"])
            except Exception:
                pass
    csp_hosts = {}
    for w in result["wafs"]:
        csp = w.get("csp") or {}
        if csp.get("blocks_inline"):
            csp_hosts[w["host"]] = True
    if csp_hosts:
        for f in result["findings"]:
            if refine.host(f.get("url", "")) in csp_hosts:
                f["csp"] = "blocks-inline"
    do_confirm = _confirm_decision(args, confirm.available(), _isatty())

    def _dom_lines():
        out = []
        for d in result.get("dom") or []:
            if not d.get("verified"):
                continue
            out.append({"method": "DOM", "url": d.get("poc") or d.get("url", ""),
                        "param": ",".join(d.get("sources") or []),
                        "context": ",".join(d.get("sinks") or []),
                        "confidence": d.get("how", ""), "severity": d.get("severity", ""),
                        "payload": d.get("payload", ""), "verified": True})
        return out

    last_flush = [time.monotonic()]

    def _confirm_progress(_x):
        now = time.monotonic()
        if _x.get("verified") or now - last_flush[0] >= REPORT_EVERY:
            last_flush[0] = now
            _flush_report(result)
        if _x.get("verified"):
            _detect_split(scanner.dedup_findings(result.get("findings", [])) + _dom_lines())

    if do_confirm and not interrupted:
        if not confirm.available():
            print("[dogrulama] Playwright kurulu degil - kesinlik (FP'siz) modu "
                  "atlandi. Kurulum: py -3.11 -m pip install playwright && "
                  "py -3.11 -m playwright install chromium")
        auth_headers = _header_dict(args.headers)
        if args.cookie:
            auth_headers["Cookie"] = args.cookie
        try:
            csum = confirm.run(result["findings"], result["dom"],
                               timeout=args.confirm_timeout, capture=True,
                               storage_state=session_state,
                               auth_headers=auth_headers or None,
                               dom_wait=args.confirm_wait,
                               pages=result.get("dom_pages"),
                               taint_per_host=args.taint_pages,
                               dom_brute_cap=args.dom_brute_cap,
                               on_progress=_confirm_progress,
                               user_agent=args.user_agent or http.DEFAULT_UA,
                               rps=args.rps or stealth["rps"],
                               done_confirm=(st.confirmed if st is not None else None),
                               on_confirm=(st.mark_confirm if st is not None else None),
                               done_pages=(st.tainted if st is not None else None),
                               on_page=(st.mark_taint if st is not None else None),
                               on_page_start=(st.mark_taint_start if st is not None else None),
                               on_confirm_start=(st.mark_confirm_start if st is not None
                                                 else None),
                               stall_limit=args.stall_limit,
                               stall_exit=_stall_exit_fn(st),
                               stall_hard=st is not None,
                               stalled=(st.stalled if st is not None else None),
                               retry=(st.retry if st is not None else None),
                               on_retry_start=(st.mark_retry_start if st is not None
                                               else None),
                               recycle=args.browser_recycle)
        except Exception as exc:
            confirm_broken = st is not None
            sys.stderr.write("[uyari] dogrulama hatasi, dogrulanmamis raporlaniyor: %s: %s\n"
                             % (type(exc).__name__, str(exc).splitlines()[0] if str(exc) else ""))
            if confirm_broken:
                sys.stderr.write("[uyari] --state ile calisiyor: dogrulanmayan sayfalar "
                                 "isaretlenmedi, sorun giderilince --resume ile surer\n")
            csum = {"supported": False, "confirmed": 0,
                    "candidates": len(result["findings"]),
                    "dom_confirmed": 0, "dom_candidates": len(result["dom"])}
        result["confirm"] = csum
        if csum.get("supported"):
            print("[dogrulama] %d/%d bulgu, %d/%d DOM adayi tarayicida "
                  "yurutulerek dogrulandi; %d sayfa calisma aninda izlendi"
                  % (csum["confirmed"], csum["candidates"],
                     csum["dom_confirmed"], csum["dom_candidates"],
                     csum.get("taint_pages", 0)))
            ncond = len([d for d in result.get("dom") or [] if d.get("verified")
                         and d.get("precondition")])
            if ncond:
                csum["dom_conditional"] = ncond
                print("[dogrulama] DOM dogrulamalarinin %d tanesi KOSULLU: deger tarayici "
                      "deposundan geliyor ve onu adresten yazan sayfa bulunamadi (tek "
                      "basina somurulemez)" % ncond)
            if csum.get("taint_pages_skipped"):
                print("[dogrulama] UYARI: %d sayfa --taint-pages siniri yuzunden "
                      "izlenmedi (0 = sinirsiz)" % csum["taint_pages_skipped"])
            if csum.get("taint_hits_skipped"):
                print("[dogrulama] %d kaynak-sink akisi kacislandigi ya da sinir "
                      "yuzunden denenmedi" % csum["taint_hits_skipped"])
            if csum.get("browser_recycles"):
                print("[dogrulama] tarayici bellek icin %d kez kapatilip yeniden acildi (%d sayfada bir)"
                      % (csum["browser_recycles"], args.browser_recycle))
            if csum.get("retried"):
                print("[dogrulama] takilan %d is sonda yeniden denendi, %d tamamlandi"
                      % (csum["retried"], csum.get("retry_ok", 0)))
            nc = getattr(runlog.get(), "n_cached", 0)
            if nc:
                print("[dogrulama] %d script/stil istegi tarayici onbelleginden verildi" % nc)
            if csum.get("interrupted"):
                interrupted = True
                print("[dogrulama] kesildi: o ana kadarki sonuclar yaziliyor")
            if csum.get("aborted"):
                interrupted = True
                aborted = True
                print("[dogrulama] DURDU (%s): bitmeyen sayfalar isaretlenmedi, --resume "
                      "ile yeniden taranir" % csum["aborted"])
            if not csum.get("interrupted") and not csum.get("aborted"):
                ndown = confirm.downgrade_unverified(result["findings"], True)
                if ndown:
                    print("[dogrulama] %d bulgu statik 'confirmed' idi ama tarayicida "
                          "tetiklenmedi -> 'unconfirmed'" % ndown)
        if args.confirmed_only:
            if csum.get("supported"):
                result["findings"] = [f for f in result["findings"] if f.get("verified")]
                result["dom"] = [d for d in result["dom"] if d.get("verified")]
            else:
                print("[dogrulama] UYARI: --confirmed-only istendi ama dogrulama "
                      "calismadi; bulgular DUSURULMEDI, hepsi dogrulanmamis raporlaniyor")
    if st is not None:
        st.close()
    if interrupted:
        if args.state_path:
            print("[devam] kaldigi yerden surdurmek icin ayni komuta --resume ekle "
                  "(durum: %s)" % args.state_path)
        else:
            print("[devam] kesintiden sonra devam icin bir dahaki taramada "
                  "--state DOSYA kullan, sonra --resume")
    split = _detect_split(scanner.dedup_findings(result.get("findings", [])) + _dom_lines())
    if split:
        conf_path, nunv, nver = split
        print("[detect] %d dogrulanmamis -> %s" % (nunv, args.detectpath))
        if nver:
            print("[confirmed] %d dogrulanmis (tik) -> %s" % (nver, conf_path))
    try:
        print(report.render(result))
    except Exception:
        pass
    rl = runlog.get()
    if rl.active:
        try:
            rl.save_result(report.to_json(result))
        except Exception as exc:
            rl.error("sonuc-yazimi", exc)
        fs = result.get("findings", [])
        ds = result.get("dom", [])
        rl.summary = {"bulgu": len(fs), "dogrulanan": sum(1 for f in fs if f.get("verified")),
                      "dom": len(ds), "dom_dogrulanan": sum(1 for d in ds if d.get("verified")),
                      "dogrulama": result.get("confirm"),
                      "kapsam": result.get("coverage")}
        rl.status_hint = "kesildi" if interrupted else "tamamlandi"
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(report.to_json(result))
            print("\n[json] %s" % args.output)
        except Exception as exc:
            sys.stderr.write("[uyari] json yazilamadi: %s\n" % type(exc).__name__)
    if args.html_output:
        try:
            target = permitted[0] if permitted else "scan"
            with open(args.html_output, "w", encoding="utf-8") as f:
                f.write(report.to_html(result, target))
            print("[html] %s" % args.html_output)
        except Exception as exc:
            sys.stderr.write("[uyari] html yazilamadi: %s\n" % type(exc).__name__)
    skipped = report.skipped_targets(result)
    if skipped:
        import os as _os
        base = args.output or args.html_output
        if base:
            root = _os.path.splitext(base)[0]
            skip_path = root + "_TARANMADI.txt"
        else:
            skip_path = "xpars_TARANMADI.txt"
        n_host = sum(1 for s in skipped if s["tur"] == "host")
        n_dom = sum(1 for s in skipped if s["tur"] == "dom")
        n_bul = sum(1 for s in skipped if s["tur"] == "bulgu")
        n_par = sum(1 for s in skipped if s["tur"] == "param")
        print("[TARANMADI] UYARI: %d hedef otomatik taranamadi/dogrulanamadi "
              "(%d host, %d bulgu, %d DOM, %d param) - SESSIZCE ATLANMADI, elle incele"
              % (len(skipped), n_host, n_bul, n_dom, n_par))
        try:
            with open(skip_path, "w", encoding="utf-8") as f:
                f.write(report.skipped_text(skipped))
            print("[TARANMADI] liste -> %s" % skip_path)
        except Exception as exc:
            sys.stderr.write("[uyari] TARANMADI listesi yazilamadi: %s\n"
                             % type(exc).__name__)
    if aborted and args.state_path:
        return STALL_EXIT_CODE
    if confirm_broken:
        return 4
    if args.fail_on_finding and result["findings"]:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())

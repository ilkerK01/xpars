from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict
from urllib.parse import urlsplit

from . import runlog

LEDGER = "hukumler.jsonl"
VERDICTS = ("tp", "fp", "belirsiz")
EXAMPLES = 3
WEIGHT = {"kirilma": 5, "dom-akis": 4, "takilma": 4, "dogrulanmadi": 3, "butce": 3,
          "taranmadi": 3, "waf": 2, "prob": 1, "hata": 1}
TITLE = {
    "kirilma": "Yansidi, ham ozel karakter var, bulgu yok (kacmis XSS adayi)",
    "dom-akis": "DOM akisi goruldu, dogrulanmadi",
    "takilma": "Tarayici takildi, sayfa atlandi ya da ertelendi",
    "dogrulanmadi": "Tespit edildi, tarayicida dogrulanmadi",
    "butce": "Istek butcesi bitti, bulgu yok",
    "taranmadi": "Ag hatasi ya da engel yuzunden taranamadi",
    "waf": "WAF engeli",
    "prob": "Taban yansidi, prob yansimadi",
    "hata": "Yakalanan hata",
}
_FRAME = re.compile(r'File "([^"]+)", line (\d+),? in (\S+)')
_NUM = re.compile(r"\d+")
_URLISH = re.compile(r"https?://\S+")


def _host(u):
    try:
        return urlsplit(u or "").hostname or ""
    except Exception:
        return ""


def _norm(text):
    return _NUM.sub("N", _URLISH.sub("URL", str(text or "")))[:90]


def _run_dirs(roots):
    out = []
    for root in roots:
        if os.path.isfile(os.path.join(root, "calisma.json")):
            out.append(root)
            continue
        try:
            names = sorted(os.listdir(root))
        except OSError:
            continue
        for n in names:
            d = os.path.join(root, n)
            if os.path.isfile(os.path.join(d, "calisma.json")):
                out.append(d)
    return out


def _events(path):
    try:
        fh = open(path, encoding="utf-8", errors="replace")
    except OSError:
        return
    with fh:
        for line in fh:
            try:
                o = json.loads(line)
            except ValueError:
                continue
            if isinstance(o, dict):
                yield o


def _stack_site(text):
    if not text.strip():
        return "dokum bos"
    skip_fn = ("_watch", "watch", "fn", "<module>", "main", "_main")

    def own(path):
        low = path.replace("\\", "/").lower()
        return "/xpars/" in low and not low.endswith("/pulse.py")

    head, _, rest = text.partition("bekleyen cagri:")
    if rest:
        block = re.split(r"\n(?:Thread 0x|Current thread)", rest)[0]
        frames = [f for f in _FRAME.findall(block) if own(f[0])]
        if frames:
            path, line, fn = frames[-1]
            return "%s:%s %s" % (os.path.basename(path), line, fn)
    for path, line, fn in _FRAME.findall(text):
        if own(path) and fn not in skip_fn:
            return "%s:%s %s" % (os.path.basename(path), line, fn)
    return "xpars cercevesi yok"


class Collector:

    def __init__(self):
        self.classes = {}
        self.seen = set()
        self.builds = defaultdict(lambda: Counter())
        self.statuses = Counter()
        self.stacks = Counter()
        self.findings = {}
        self.slow_hosts = Counter()
        self.n_runs = 0
        self.first = None
        self.last = None

    def _add(self, kind, sig, item_key, host, example, build):
        key = (kind,) + tuple(sig)
        uniq = (key, item_key)
        c = self.classes.get(key)
        if c is None:
            c = self.classes[key] = {"tur": kind, "imza": list(sig), "adet": 0,
                                      "hostlar": set(), "ornek": [], "surum": set()}
        if uniq in self.seen:
            return
        self.seen.add(uniq)
        c["adet"] += 1
        if host:
            c["hostlar"].add(host)
        if build:
            c["surum"].add(build)
        if len(c["ornek"]) < EXAMPLES and example:
            c["ornek"].append(example)

    def _param(self, o, build):
        v = o.get("karar")
        u, p, m = o.get("u"), o.get("p"), o.get("m")
        item = (m, u, p)
        host = _host(u)
        ctx = ",".join(o.get("ctx") or [])
        ham = "".join(sorted(set(o.get("ham") or "") & set("<>\"'`()")))
        ex = {"m": m, "u": u, "p": p, "ctx": ctx, "ham": o.get("ham"),
              "kesit": o.get("kesit"), "kod": o.get("kod")}
        if v == "bulgu":
            self.findings[(u, p)] = {"ctx": ctx, "how": o.get("how"), "conf": o.get("conf")}
            if o.get("conf") == "behind-waf":
                self._add("waf", ("bulgu-waf-arkasi", ctx), item, host, ex, build)
            return
        if v == "yansidi-kirilma-yok" and (set(ham) & set("<>\"'") or
                                             ("`" in ham and "script" in ctx)):
            self._add("kirilma", (ctx, ham, str(o.get("ct") or "")[:24]), item, host, ex, build)
        if o.get("butce_bitti"):
            self._add("butce", (ctx,), item, host, ex, build)
        if v == "waf-taban-engeli":
            self._add("waf", ("taban-engeli", str(o.get("kod"))), item, host, ex, build)
        elif o.get("waf_kesildi"):
            self._add("waf", ("yuk-engeli", ctx), item, host, ex, build)
        if v == "prob-yansimadi":
            self._add("prob", (ctx,), item, host, ex, build)

    def _confirm(self, o, build):
        u, p = o.get("u"), o.get("p")
        ctx = o.get("ctx")
        ctx = ",".join(ctx) if isinstance(ctx, list) else str(ctx or "")
        self.findings.setdefault((u, p), {"ctx": ctx, "how": o.get("how"),
                                          "conf": None})
        if o.get("verified"):
            self.findings[(u, p)]["dogrulandi"] = True
            return
        why = _norm(o.get("verify_skip") or "tarayicida tetiklenmedi")
        self._add("dogrulanmadi", (ctx, why), (o.get("m"), u, p), _host(u),
                  {"m": o.get("m"), "u": u, "p": p, "ctx": ctx,
                   "payload": o.get("payload"), "neden": o.get("verify_skip")}, build)

    def _dom(self, o, build):
        u = o.get("u")
        host = _host(u)
        if o.get("takildi") or o.get("coktu"):
            self._add("takilma", ("dom", "coktu" if o.get("coktu") else "takildi"),
                      ("dom", u), host, {"u": u}, build)
        for h in (o.get("iz") or {}).get("akislar") or []:
            if h.get("sonuc") == "dogrulandi":
                continue
            src = str(h.get("kaynak"))
            sig = (src.split(":")[0], str(h.get("sink")), str(h.get("kacis")),
                   str(h.get("sonuc")))
            self._add("dom-akis", sig, ("dom", u, src) + sig, host,
                      {"u": u, "kaynak": h.get("kaynak"), "sink": h.get("sink"),
                       "kacis": h.get("kacis"), "sonuc": h.get("sonuc")}, build)

    def feed(self, d):
        try:
            with open(os.path.join(d, "calisma.json"), encoding="utf-8") as fh:
                meta = json.load(fh)
        except (OSError, ValueError):
            meta = {}
        build = meta.get("commit") or meta.get("kod_ozeti") or "bilinmiyor"
        b = self.builds[build]
        self.n_runs += 1
        b["kosu"] += 1
        status = str(meta.get("durum") or "bilinmiyor")
        self.statuses[status] += 1
        if status == "calisiyor":
            b["sert_olum"] += 1
        b["sure_sn"] += int(meta.get("sure_sn") or 0)
        b["istek"] += int(meta.get("istek") or 0)
        start = meta.get("baslangic")
        if start:
            self.first = min(self.first or start, start)
            self.last = max(self.last or start, start)
        stalls = b["takilma"]
        for o in _events(os.path.join(d, "olaylar.jsonl")):
            t = o.get("t")
            if t == "param":
                b["parametre"] += 1
                self._param(o, build)
            elif t == "dogrulama":
                self._confirm(o, build)
            elif t == "dom":
                b["dom_sayfa"] += 1
                self._dom(o, build)
            elif t == "hata":
                yer = str(o.get("yer"))
                if "takildi" in yer:
                    b["takilma"] += 1
                else:
                    self._add("hata", (yer, str(o.get("tur")), _norm(o.get("mesaj"))),
                              (yer, o.get("mesaj"), d), "", {"mesaj": o.get("mesaj")}, build)
            elif t == "takildi-atlandi" and not o.get("yeniden"):
                self._add("takilma", ("iki kez takildi, atlandi",), ("atla", o.get("u")),
                          _host(str(o.get("u"))), {"u": o.get("u")}, build)
            elif t in ("ag-hatasi-birakildi",):
                self._add("taranmadi", ("ag-hatasi",), ("ag", o.get("u")),
                          _host(str(o.get("u"))), {"u": o.get("u")}, build)
            elif t == "yavaslama":
                self.slow_hosts[str(o.get("host"))] += 1
            elif t == "bellek-dolu":
                b["bellek_bekleme"] += 1
        sp = os.path.join(d, "takilma-yigini.txt")
        if os.path.isfile(sp):
            try:
                with open(sp, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                if text.strip() or b["takilma"] > stalls or status == "calisiyor":
                    self.stacks[(build, _stack_site(text))] += 1
            except OSError:
                pass

    def verdicts(self, ledger):
        per = defaultdict(lambda: Counter())
        n = 0
        for o in _events(ledger) if ledger and os.path.isfile(ledger) else ():
            n += 1
            f = self.findings.get((o.get("u"), o.get("p"))) or {}
            sig = (o.get("ctx") or f.get("ctx") or "?", o.get("how") or f.get("how") or "?")
            per[sig][o.get("hukum")] += 1
        return n, per

    def result(self, ledger=None):
        classes = []
        for c in self.classes.values():
            score = WEIGHT.get(c["tur"], 1) * max(1, len(c["hostlar"]))
            classes.append({"tur": c["tur"], "imza": c["imza"], "adet": c["adet"],
                            "host": len(c["hostlar"]), "puan": score,
                            "surum": sorted(c["surum"]), "ornek": c["ornek"]})
        classes.sort(key=lambda c: (-c["puan"], -c["adet"], c["tur"], c["imza"]))
        builds = {}
        for name, b in self.builds.items():
            row = dict(b)
            pages = b["dom_sayfa"]
            row["takilma_100_sayfa"] = round(100.0 * b["takilma"] / pages, 1) if pages else None
            row["sayfa_kosu"] = round(pages / b["kosu"], 1) if b["kosu"] else None
            builds[name] = row
        n_led, per = self.verdicts(ledger)
        return {
            "uretim": time.strftime("%Y-%m-%d %H:%M:%S"),
            "kosu": self.n_runs, "ilk": self.first, "son": self.last,
            "durumlar": dict(self.statuses.most_common()),
            "surumler": builds,
            "takilma_yeri": [{"surum": k[0], "yer": k[1], "adet": v}
                             for k, v in self.stacks.most_common(20)],
            "yavaslayan_hostlar": dict(self.slow_hosts.most_common(15)),
            "siniflar": classes,
            "hukum_sayisi": n_led,
            "hukumler": [{"ctx": k[0], "how": k[1], **{v: c.get(v, 0) for v in VERDICTS}}
                         for k, c in sorted(per.items(), key=lambda kv: -sum(kv[1].values()))],
        }


def collect(roots, ledger=None):
    col = Collector()
    for d in _run_dirs(roots):
        col.feed(d)
    return col.result(ledger)


def _repro(ex):
    u = ex.get("u")
    if not u or not str(u).startswith("http"):
        return None
    cmd = 'xpars -u "%s"' % u
    if ex.get("p"):
        cmd += " -p %s" % ex["p"]
    return cmd


def render(res):
    L = ["# xpars geri besleme", ""]
    L.append("- uretim: %s; kosu sayisi: %d (%s .. %s)" % (
        res["uretim"], res["kosu"], res.get("ilk") or "-", res.get("son") or "-"))
    L.append("- bitis durumlari: %s" % (", ".join(
        "%s=%d" % kv for kv in res["durumlar"].items()) or "-"))
    L.append("- 'calisiyor' kalan kosu = ozet yazamadan olen surec (sert olum ya da disaridan "
             "oldurme)")
    L.append("")
    L.append("## Surume gore saglik")
    for name, b in res["surumler"].items():
        L.append("- %s: kosu %d, sert olum %d, DOM sayfasi %d, takilma %d "
                 "(100 sayfada %s), kosu basina sayfa %s, parametre %d, istek %d, sure %d sn" % (
                     name, b.get("kosu", 0), b.get("sert_olum", 0), b.get("dom_sayfa", 0),
                     b.get("takilma", 0), b.get("takilma_100_sayfa"), b.get("sayfa_kosu"),
                     b.get("parametre", 0), b.get("istek", 0), b.get("sure_sn", 0)))
    L.append("")
    L.append("## Takilma yeri (yigin dokumunden)")
    for row in res["takilma_yeri"]:
        L.append("- %d kez: %s (surum %s)" % (row["adet"], row["yer"], row["surum"]))
    if not res["takilma_yeri"]:
        L.append("- dokum yok")
    L.append("")
    L.append("## Gelistirme adaylari (puan = agirlik x host sayisi)")
    for i, c in enumerate(res["siniflar"], 1):
        L.append("")
        L.append("### %d. %s" % (i, TITLE.get(c["tur"], c["tur"])))
        L.append("- imza: %s; adet %d, host %d, puan %d, surum %s" % (
            " | ".join(str(x) for x in c["imza"]) or "-", c["adet"], c["host"], c["puan"],
            ", ".join(c["surum"]) or "-"))
        for ex in c["ornek"]:
            bits = ["%s=%s" % (k, ex[k]) for k in ("m", "u", "p", "ctx", "ham", "payload",
                                                    "kaynak", "sink", "kacis", "sonuc",
                                                    "neden", "mesaj") if ex.get(k)]
            L.append("  - " + " ".join(bits))
            if ex.get("kesit"):
                L.append("    kesit: `%s`" % str(ex["kesit"]).replace("`", "'").replace(
                    "\n", " ")[:300])
            rp = _repro(ex)
            if rp:
                L.append("    dene: `%s`" % rp)
    if not res["siniflar"]:
        L.append("- kayitlarda aday yok")
    L.append("")
    L.append("## Elle verilen hukumler (%d)" % res["hukum_sayisi"])
    for h in res["hukumler"]:
        L.append("- ctx=%s how=%s: gercek %d, yanlis %d, belirsiz %d" % (
            h["ctx"], h["how"], h["tp"], h["fp"], h["belirsiz"]))
    if not res["hukumler"]:
        L.append("- hukum yok; `python -m xpars.feedback hukum --url U --param P --hukum tp|fp`")
    if res["yavaslayan_hostlar"]:
        L.append("")
        L.append("## En cok yavaslatan hostlar")
        L.append("- " + ", ".join("%s=%d" % kv for kv in res["yavaslayan_hostlar"].items()))
    return "\n".join(L) + "\n"


def add_verdict(ledger, url, param, verdict, note="", ctx=None, how=None):
    if verdict not in VERDICTS:
        raise ValueError("hukum %s olmali" % "|".join(VERDICTS))
    rec = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "u": runlog.mask_url(url), "p": param,
           "hukum": verdict}
    if note:
        rec["not"] = note
    if ctx:
        rec["ctx"] = ctx
    if how:
        rec["how"] = how
    os.makedirs(os.path.dirname(os.path.abspath(ledger)), exist_ok=True)
    with open(ledger, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


def _default_ledger():
    return os.path.join(os.path.dirname(runlog.default_root()), LEDGER)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "hukum":
        p = argparse.ArgumentParser(prog="xpars.feedback hukum")
        p.add_argument("--url", required=True)
        p.add_argument("--param", default="")
        p.add_argument("--hukum", required=True, choices=VERDICTS)
        p.add_argument("--not", dest="note", default="")
        p.add_argument("--ctx", default=None)
        p.add_argument("--how", default=None)
        p.add_argument("--defter", default=_default_ledger())
        a = p.parse_args(argv[1:])
        add_verdict(a.defter, a.url, a.param, a.hukum, a.note, a.ctx, a.how)
        print("[hukum] %s" % a.defter)
        return 0
    p = argparse.ArgumentParser(prog="xpars.feedback")
    p.add_argument("roots", nargs="*", default=[runlog.default_root()],
                   help="kosu kaydi klasorleri (her biri ya da alt klasorleri calisma.json icerir)")
    p.add_argument("-o", "--out", default=None, help="cikti klasoru (vars. ilk kok)")
    p.add_argument("--defter", default=_default_ledger())
    a = p.parse_args(argv)
    res = collect(a.roots, a.defter)
    out = a.out or a.roots[0]
    os.makedirs(out, exist_ok=True)
    md = os.path.join(out, "GERI_BESLEME.md")
    with open(md, "w", encoding="utf-8") as fh:
        fh.write(render(res))
    with open(os.path.join(out, "geri_besleme.json"), "w", encoding="utf-8") as fh:
        json.dump(res, fh, ensure_ascii=False, indent=1)
    print("[geri besleme] %d kosu, %d sinif: %s" % (res["kosu"], len(res["siniflar"]), md))
    return 0


if __name__ == "__main__":
    sys.exit(main())

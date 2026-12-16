# xpars

xpars is a context-aware scanner for reflected, DOM-based and stored cross-site
scripting (XSS). It is a clean-room, original Python implementation derived from the
observed behaviour of xss0r (analysed with Anka); none of the original tool's code,
payload database or branding is copied.

The design goal, in priority order, is:

1. **Miss no real XSS.** A true vulnerability must never be silently dropped.
2. **Keep false positives low.** Once recall is safe, noise is reduced.

Use it only against targets you own or hold written authorisation to test.

---

## What it finds

- **Reflected XSS** in URL query parameters, URL path segments, GET/POST form fields,
  flat and nested JSON bodies, multipart form fields, GraphQL `variables`/`query`,
  HTTP headers and cookies.
- **DOM-based XSS** by hooking the live sinks of every page (inline scripts and
  external `.js`) and tracing taint from each source to each sink in a real browser.
- **Stored / second-order XSS** by injecting a marked payload and then searching the
  rest of the crawled corpus for it.
- **Blind XSS** via an out-of-band beacon and a built-in callback collector.
- **Client-side template injection** (Angular/Vue `{{expr}}` evaluation).
- **CRLF / header injection leading to XSS** (opt-in).

---

## Install

```
pip install -e .
```

Browser verification needs Playwright + Chromium (strongly recommended, enabled by
default when present):

```
py -3.11 -m pip install playwright
py -3.11 -m playwright install chromium
```

Without Playwright, xpars still runs: it reports findings as statically detected
(`reflected`) but cannot confirm execution in a browser.

---

## Quick start

```
# A single URL with parameters
python -m xpars --get -u "http://host/path?p=1"

# A list of URLs, custom payloads, JSON report
python -m xpars --get --urls targets.txt --payloads payloads.txt -o report.json

# Give a domain; xpars crawls it, cleans the surface and scans
python -m xpars -u example.com --crawl
python -m xpars -u example.com --crawl 2 --max-pages 100

# Leave nothing out: every opt-in vector at once (more requests)
python -m xpars -u example.com --crawl --thorough --html report.html
```

There are two input styles:

1. **Direct** — a URL (or a `--urls` list) with parameters is tested as given.
2. **Discovery** — give a domain and `--auto`/`--crawl`; xpars crawls links, GET/POST
   forms, inline JS, external `.js`, `robots.txt` and the sitemap, cleans the surface,
   then scans. Add `--passive` for Wayback/urlscan/OTX URL harvesting.

---

## How it works (pipeline)

```
discover targets ─▶ probe reflection ─▶ classify context ─▶ pick payloads
      │                                                            │
      ▼                                                            ▼
 (crawl / passive /                                       send & measure survival
  --discover hidden params)                                        │
                                                                   ▼
                                                 build finding ─▶ browser confirmation
                                                                   │
                                                                   ▼
                                                      report (JSON / text / HTML)
```

1. **Target discovery.** Visible query parameters are always tested. Arjun-style
   anomaly-based hidden-parameter mining (`--discover`) runs **by default** (disable with
   `--no-discover` on sensitive/low-intensity targets, since it adds requests); with
   `--crawl` xpars walks the site; with `--passive` it pulls historical URLs. Parameter
   names seen in a page's own HTML/JS are fed to the discovery wordlist.
2. **Reflection probe.** A unique marker, closed by a trailing sentinel, is injected.
   The reflected slice is aligned so each character is judged independently: raw,
   HTML-entity-encoded, or JS-escaped. The application's own `">` characters cannot be
   mistaken for the probe's.
3. **Context classification.** Every reflection is placed in a context — `html`,
   `attribute` (quoted/unquoted), `event_handler`, `script`, `rcdata`, `style`,
   `comment`, `uri` (href/src, `javascript:`), `json`, `encoded`. A parameter can reflect
   in several places at once; xpars collects them all and selects the most exploitable
   one, missing none.
4. **Payload selection.** Payloads are chosen per context, then expanded with evasion
   mutations when a filter or WAF is in the way.
5. **Finding construction.** A finding's static `confidence` reflects how exploitable the
   context looks (see Confidence levels below).
6. **Browser confirmation.** When Playwright is present, each finding is replayed in
   Chromium with the `window.alert/confirm/prompt` dialog hooked by a unique marker. Only
   a dialog opened by that exact marker counts; the page's own `alert()` never produces a
   finding.

---

## Detection model

- **Character survival map.** For each probe xpars measures which of
  `` < > ' " ` ( ) ; / { } = \ `` passed through raw, which were entity-encoded, and
  which were escaped (the `ham-kar` / raw-char field). Payload choice and bypass
  decisions follow this map; a payload that depends on a character which never survives
  is not sent at all.
- **Skeleton match.** Even when a payload is not reflected byte-for-byte (whitespace
  stretched, partial transform), if the tag + event-handler signature appears raw and
  together it counts as landed. Escaped `&lt;` and the page's own tags do not create a
  false positive.
- **Script-context guards.** A reflection inside a `<script src="...">` **attribute** (a
  URL value) is not treated as inline JS and does not report a quote-break; only a
  reflection inside the script **body** can break a JS string. Reflections that fall into
  a `//` or `/* */` comment count only if a real line terminator (`\n`, `\r`, U+2028) or
  `*/` survives raw.
- **Encoding-aware attribute contexts.** An HTML-entity-encoded quote (`&#39;`) inside an
  `onclick="f('INPUT')"` handler is decoded by the browser and breaks the JS string, so
  the `event_handler` context is tried separately. The same reasoning drives the `srcdoc`
  context (`<iframe srcdoc="...">`) and the `uri` context (`<script src=...>` takes a
  `data:text/javascript,` payload, since `javascript:` does not run there).
- **Error-page awareness.** If a page returns 403 but still reflects the input raw (its
  own error page), that is not treated as a WAF block; context and payload testing
  continues.
- **JSON awareness.** Reflections in a `application/json` body are marked `medium` (a pure
  JSON API is usually not executable); `<script type="application/json">` data blocks are
  not mistaken for executable script unless a real `</script>` breakout exists.

---

## Attack surfaces (entry points)

| Surface | Flag | Default |
|---|---|---|
| URL query parameters | — | on |
| GET/POST form fields | — | on (POST off with `--no-post`) |
| Flat & nested JSON body | `--data` / `--json` / `--json-data` | with data |
| Multipart form fields | `--multipart` | off |
| GraphQL `variables`/`query` | `--graphql-query` | off |
| URL path segments | `--path-scan` | off |
| HTTP headers | `--header-scan` | off |
| Cookies | `--header-scan` / `--cookie` | off |
| Client-side template injection | `--csti` | off |
| CRLF / header-injection to XSS | `--crlf` | off |
| Stored / second-order | `--stored` | off |
| Blind (OOB) | `--blind-url` + `--blind-listen` | off |
| Hidden parameters (anomaly mining) | `--discover` / `--no-discover` | **on** |
| HTTP Parameter Pollution | `--hpp` | off |
| **All of the opt-in vectors above** | `--thorough` | off |

`--thorough` turns on `--path-scan`, `--header-scan`, `--csti`, `--crlf`, `--hpp` and
`--discover` together, for a run that leaves no supported vector out. It sends many more
requests; pair it with `--rps` and `--max-pages` on sensitive targets.

### HTTP Parameter Pollution (`--hpp`)

When a parameter shows no reflection with a single value, xpars retries it as a duplicate
parameter (`name=benign&name=PAYLOAD` and `name=PAYLOAD&name=benign`). Back-ends and WAFs
disagree on which copy wins (first, last, or concatenated); a value that only reaches the
application through the duplicate is a reflection a single-value probe would miss. Such a
finding carries `hpp=last`/`hpp=first`, and browser confirmation replays the same
duplicate-parameter request so it is verified the same way as any other finding.

### Hidden parameter discovery (`--discover`)

Arjun-style anomaly-based mining. xpars first fingerprints a stable response (status,
header set, length, line/word counts, redirects) with a few random requests and discards
any factor that changes on its own (false-positive guard). It then splits the wordlist
into chunks, sends each chunk in one request, and binary-searches any anomalous chunk down
to the single responsible parameter, verifying each candidate with a second request. Found
parameters feed straight into the XSS engine (context → payload → browser confirmation).

- `--discover-full` — larger embedded wordlist (`xpars/data/params.txt`).
- `--param-wordlist file.txt` — your own list (e.g. SecLists).
- `--discover-endpoints N` — how many distinct endpoints per host to mine.

---

## Confidence levels

Each finding carries a `confidence`. These are distinct from the `verified` flag set by
the browser.

| Level | Meaning |
|---|---|
| `confirmed` | Static analysis judged the context executable **and** the payload landed working. Still a *static* verdict, not a browser test. |
| `unconfirmed` | Was statically `confirmed`, but the browser ran it and the dialog did **not** fire. The real browser overrides the static guess (downgraded only when confirmation actually ran, was not interrupted, and did not skip the finding). |
| `reflected` | Input reflects but the static context is not clearly executable. |
| `behind-waf` | The payload request was blocked (403/406/429/503 or a block page); the reflection exists but could not be exercised through the filter. |
| `non-executable` | Reflection in a pure JSON (`application/json`) response body: not executable on its own. |

`confidence` is a separate axis from `severity` (`critical`/`high`/`medium`/`low`), which
ranks impact. A header/cookie reflection, for example, is `medium` severity regardless of
its confidence.

The `verified: true` field is the strongest signal: the payload opened a dialog in a real
Chromium. A finding that is `verified` is a confirmed, executing XSS. The text report marks
these with a tick and moves them to the `-confirmed` detect file.

> Why `unconfirmed` exists: previously a statically `confirmed` finding that the browser
> could not reproduce still read as `confirmed` in the detect line, which was misleading.
> Now, when browser confirmation runs cleanly and does not reproduce it, the level is
> lowered to `unconfirmed` so the report does not overstate the result.

---

## Browser confirmation (details)

- Self-firing payloads are `critical`; payloads that need hover/click/focus on a *visible*
  element are `high` + `trigger=interaction`. Synthetic events are not sent to hidden
  elements.
- Header/cookie findings, even if they fire, are `medium` + a note: the victim's browser
  does not send that value, so without a chain they are out of scope for most programs.
- POST-JSON/GraphQL: if the response is not `text/html` it is not written to a page or
  verified; if verified it is `high`. A GET response that is not HTML/XML/SVG (e.g.
  `application/json`) is never handed to the browser.
- If `alert` is blocked and responses turn to 403/406/429/503, the same payloads are
  retried with `confirm`/`prompt`. For truncated reflections, short `alert(xqm)` forms are
  tried (the marker is pre-seeded as `window.xqm`); the PoC is written as `alert(1)`.
- The browser phase honours `--user-agent`, `-H`, `--cookie` and `--rps`. Image, media and
  font requests are blocked; script/style responses are cached in memory and replayed on
  later pages (64 MB per browser; `no-store`, `Vary: Cookie`, redirects and responses over
  4 MB are not cached). The interaction step never clicks delete/logout/pay/submit buttons.
- **Runtime DOM taint.** Each page is opened with a separate canary per source: query
  names, `#/` route params, hash and in-hash `k=v` pairs, `window.name`, `postMessage`,
  `location.pathname`, `document.referrer`, storage and cookies. `postMessage` is sent from
  a foreign origin and from origins derived from the page's own
  `origin.indexOf/includes/startsWith(...)` checks. Hooked sinks include
  innerHTML/outerHTML/insertAdjacentHTML/document.write(ln)/eval/Function/setTimeout(-string)/
  setInterval(-string)/setAttribute(on*, href, src)/srcdoc/DOMParser.parseFromString/
  Range.createContextualFragment/script.src/window.open. When a canary reaches a sink, the
  page is reopened with a sink-appropriate payload (markup, JS break, `javascript:`) and a
  dialog is awaited. Names read via `URLSearchParams.get` are collected at runtime and
  retried in a second pass. External (CDN) scripts are covered too.
- **Watchdog & resume.** If a page job makes no progress for `--stall-limit` seconds the
  browser is killed; with `--state` the process exits 75 and `--resume` continues, the
  stalled job retried once at the end and then skipped permanently. Finished work is never
  repeated. See the state/resume notes under Flags.

---

## Flags reference

**Input & crawl**

- `--get`, `-u URL`, `--urls FILE`, `--crawl [DEPTH]`, `--max-pages N`, `--auto`,
  `--passive`, `--passive-sources wayback,urlscan,otx,crtsh,hackertarget`, `--subdomains`,
  `--scope`, `--exclude`, `--endpoints FILE`.

**Payloads**

- `--payloads FILE` — your own list.
- `--full-payloads` — expanded pool (`xpars/data/payloads_full.txt`, ~4500 vectors, brand
  traces stripped); thorough but slow.
- `--evade` — multiply payloads with encoding variants when a WAF/filter is present.
- `--param-budget N` — max payload requests per parameter (default 600; `--recall` raises to
  3000; 0 = unlimited).

**Vectors** (see the table above): `--path-scan`, `--header-scan`, `--csti`, `--crlf`,
`--multipart`, `--stored` (+ `--stored-max N`), `--hpp`, `--discover` (+ `--discover-full`,
`--param-wordlist`, `--discover-endpoints`, `--discover-method`), `--brute-params`,
`--graphql-query`/`--graphql-vars`/`--graphql-url`, `--blind`/`--blind-url`/`--blind-listen`/
`--blind-wait`, `--thorough`.

**Network & politeness**

- `--proxy http://127.0.0.1:8080` (route through Burp), `--rps N` (per-host requests/sec),
  `--max-rps N` (global cap across all hosts behind one CDN/WAF), `--no-adapt` (disable
  adaptive slow-down; by default 3 consecutive blocks double a host's interval, up to 8x,
  recovering one step after 2 quiet minutes), `--no-waf`, `--waf-retry-wait N`,
  `--user-agent`, `-H/--header`, `--cookie`, `--timeout`, `--delay`, `-t/--threads`,
  `--insecure` (skip TLS verification for self-signed labs).

**Browser confirmation**

- `--confirm` / `--no-confirm` (default on when Playwright is present), `--confirm-timeout`,
  `--confirm-wait MS`, `--taint-pages N`, `--dom-brute-cap N`, `--browser-recycle N`,
  `--mem-limit PCT`, `--stall-limit SEC`, `--confirmed-only` (drop everything the browser
  did not verify).

**Session & state**

- `--capture-session` / `--session FILE` (log in once, reuse auth state),
  `--state FILE` + `--resume` (durable, resumable runs), `--stop-on-confirm` (skip a host's
  remaining targets once one finding is detected there, before browser verification;
  default off).

**Output**

- `-o FILE` (JSON), `--html FILE` (single-file, no-external-resource HTML report with
  severity badges, verified-DOM count, WAF/CSP summary and a copy-run `curl` PoC per
  finding), `--detect [FILE]` (append one line per finding the moment it is found;
  verified ones move to a `-confirmed` file), `--log FILE`, `-v/--verbose`,
  `--fail-on-finding` (exit 3 if anything is found; for CI).

---

## Output & run log

Every scan writes its own record under `~/.xpars/runs/<timestamp>_<host>/` (root changes
with `--run-dir` or `XPARS_RUNS`; `--no-runlog` disables it). The last run's path is in
`~/.xpars/runs/SON.txt`. Files are written line by line, so a killed process still leaves a
record.

- `ozet.md` — command, commit, duration, request/status counts, the distribution of
  per-parameter decisions, and **near misses**: parameters that reflected and carried a raw
  `<`/quote yet produced no finding, budget-exhausted parameters, WAF blocks, findings
  detected but not browser-verified, DOM flows seen but not confirmed.
- `olaylar.jsonl` — per-parameter decision and reason (`bulgu`, `yansima-yok`,
  `yansidi-kirilma-yok`, `waf-taban-engeli`, `kapali-sayfa`, …), context, surviving
  characters, payloads sent, response excerpt; every browser confirmation; every DOM page's
  source/sink/escape/result trace; errors.
- `istekler.jsonl` — every HTTP request (method, URL, status, time, bytes); `B-` lines are
  responses the browser received.
- `konsol.txt`, `sonuc.json`, `hatalar.log`, `calisma.json` (version, pid, state).
- Cookie, `Authorization` and token/password-named parameter values are masked with `***`.

---

## Safety

- `--scope` allowlist, `--exclude` denylist. `europa.eu` and `unesco.org` are refused by
  default.
- Form submission in `--stored` can create records or emails on the target; `--no-post`
  avoids all POST/JSON form submission.
- The tool injects dialog-based proof-of-concept payloads only; it does not carry
  out-of-tool exfiltration or external-script vectors.

Flags are aligned with xss0r where they overlap: `--get`, `--urls`, `--payloads`,
`--shuffle`, `--clear`, `-t/--threads`, `--delay`, `--timeout`, `--blind`, `-H/--header`,
`--cookie`, `--user-agent`, `--scope`, `--exclude`, `-o/--output`.

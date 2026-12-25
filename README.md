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

1. **Direct**: a URL (or a `--urls` list) with parameters is tested as given.
2. **Discovery**: give a domain and `--auto`/`--crawl`; xpars crawls links, GET/POST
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
3. **Context classification.** Every reflection is placed in a context: `html`,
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
- **Backslash left raw.** When a script string escapes its quote (`\'`) but lets the
  backslash through, a payload that brings its own backslash (`\';alert(1)//`) is sent;
  an endpoint that doubles the backslash first is left alone.
- **Decoding after the filter.** If the filter removes or encodes `<` and `>` and the
  value is HTML-entity or JS-escape decoded afterwards, `&lt;svg onload=...&gt;`,
  `&#60;...&#62;` and `\u003c...\u003e` forms are tried next to the percent-encoded ones.
- **Allow-list sanitizers.** When plain `<` is encoded but `<b>` or `<a href>` comes back
  as markup, a small set of allowed-tag payloads is sent (`<a href=javascript:...>`,
  entity- and whitespace-split schemes, handlers on allowed tags). A sanitizer that
  checks the scheme is not reported.
- **Single-pass removal.** If a payload candidate exists but nothing lands, one probe
  shows which tokens the filter deletes (`<script`, `onerror=`, `javascript:`, ...).
  Payloads are then rebuilt with each deleted token nested in itself or in another
  deleted token (`<scr<scriptipt>`), or in mixed case, at most 14 requests. A filter
  that loops until nothing is left is not reported.
- **Filters that edit the payload.** When a payload comes back changed, the difference
  shows what the filter removed. Variants are rebuilt around it: the removed piece nested
  in itself, mixed case, other whitespace between tag and handler, an unclosed tag, and
  other spellings of a closing tag (`</textarea >`, `</TEXTAREA>`). At most 40 requests.
  When nothing changed visibly but no payload landed, a second round with transformed
  payloads (160 requests at most) runs before the parameter is given up.
- **Values the server decodes.** A parameter whose own value is base64 or JSON is sent
  the payload in that form, field by field. If `<`, `"` or `'` do not come back raw the
  payload is also tried percent-encoded one and two more times, in full-width Unicode
  (for servers that normalise after filtering), and on GBK/Big5/Shift_JIS pages with a
  lead byte in front of the quote. On ISO-2022-JP pages, and on pages that take their
  charset from a parameter that accepts `iso-2022-jp`, `ESC ( J` is put in front of the
  payload so the escaping backslash is decoded as a yen sign. A value that must keep its original content (a URL
  the server validates) gets the payload appended or prepended. A filter that reads only
  the start of the value is tried with 1100 characters of padding (4200 as well on
  POST), and with one size more (4200, on POST 8300) when requests were blocked, also
  when the probe passes and only real payloads are blocked. Eight
  extra probes per parameter at most; the finding says which form worked. POST form fields get the same
  pass (base64, JSON field, extra encoding, full-width, padding, kept value); the
  reproduction line and the browser confirmation send the field in that form.
- **Matrix parameters.** `;name=value` pairs in a path segment are injection points.
- **Regular-expression literals.** A reflection inside `/.../` in a script is its own
  context; a payload that closes the literal with `/` is tried, and an endpoint that
  escapes `/` is not reported.
- **Two parameters together.** When two values land in the same script, quotes are
  removed or escaped and the backslash is not, the first parameter is sent a single
  backslash and the second the code. The finding URL carries the companion value.
- **Value that lands in the policy header.** If another parameter of the same URL is
  written into `Content-Security-Policy`, a copy of each finding is made with
  `;script-src-elem 'unsafe-inline' ...` appended to that parameter. An endpoint that
  strips `;` gets no copy.
- **Markup that survives a sanitizer with `id` and `name`.** One probe checks whether a
  harmless tag keeps those attributes. If so a low-severity lead is created and the
  browser tries DOM clobbering against the globals the page's scripts read (see below).
- **JSON awareness.** Reflections in a `application/json` body are marked `medium` (a pure
  JSON API is usually not executable); `<script type="application/json">` data blocks are
  not mistaken for executable script unless a real `</script>` breakout exists.

---

## Attack surfaces (entry points)

| Surface | Flag | Default |
|---|---|---|
| URL query parameters | none | on |
| Parameter **names** (a name echoed unescaped) | none | on, one extra request per URL |
| Tag-shaped input on values that do not echo plain text | none | on, one extra request per dead parameter |
| GET/POST form fields | none | on (POST off with `--no-post`) |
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

Names found in the page itself (form fields, `URLSearchParams` calls and object
literals, query strings inside scripts) are tried first. Endpoints beyond
`--discover-endpoints` are still checked with their own page-derived names only. When the
page shows a literal value next to a name (`{debug: '1', id: n}` or `?debug=1&id=`), the
other names are tested again with that value fixed, which finds parameters that only
reflect while a sibling parameter is set.

- `--discover-full`: larger embedded wordlist (`xpars/data/params.txt`).
- `--param-wordlist file.txt`: your own list (e.g. SecLists).
- `--discover-endpoints N`: how many distinct endpoints per host to mine.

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
- **Whole query / whole fragment.** Pages that pass `location.search` or `location.hash`
  as one piece to a URL sink (`a.href`, `form.action`, `formaction`, `iframe.src`,
  `location.assign`, `window.open`, `script.src`, `base.href`, `fetch`, `xhr.open`, SVG
  `xlink:href`) are tested with the payload as the entire query or fragment. Script and
  fetch targets are tested with an address on `xpars-origin.invalid`; that host does not
  exist; every request to it is intercepted inside the browser, answered with a one-line
  `alert(marker)` script when it carries a marker and aborted otherwise, so nothing is
  resolved or sent. Prefix- and suffix-wrapped addresses (`'https://cdn' + x + '/lib.js'`,
  `x + '/api/v1'`) are covered.
- **postMessage shapes.** The source of every `message` listener is read at runtime.
  Property names it reads and the literals it compares against (`data.action === 'exec'`,
  `switch (data.type) { case 'render': ... }`) become the message shapes that are sent,
  as an object and as JSON text. Hosts named in the origin check, also when the allowed
  pattern lives in a variable outside the handler, yield attacker-reachable look-alike
  origins (`https://<host>.xpars-origin.invalid`, `https://xpars<host>`); an exact
  `origin === 'https://host'` check is therefore not reported. The message shape that
  fired is written into the finding's note. Literals that name a state-changing action
  (delete, logout, pay, save, send, ...) are never sent, and while shaped messages are
  being delivered the browser aborts every request that is not GET/HEAD/OPTIONS. Shaped
  messages have their own budget of three confirmation attempts per page and do not
  consume the budget of the other flows.
- **Storage and cookie sources.** Keys the page reads from `localStorage`,
  `sessionStorage` and `document.cookie` are collected (runtime `getItem` calls, existing
  keys, property-style reads in the page's scripts, names passed to cookie readers). One
  extra page load serves a canary for each key without writing to the real storage; a
  canary that reaches a sink is then confirmed with a payload. A key whose current value
  is JSON, or that the page passes to `JSON.parse`, keeps its JSON shape with the canary
  in every string field. Such findings carry
  `precondition: stored-source` and `medium` severity: the attacker has to be able to
  write that value first. Pages of one host with the same keys and the same scripts get
  this extra load at most three times.
- **Stored source chains.** While pages are observed, every write to `localStorage`,
  `sessionStorage` and `document.cookie` that carries the canary from the address is
  recorded with the page and the parameter that wrote it. Property-style writes
  (`localStorage.key = value`) are caught by reading the storage once the page has
  settled. When one page writes a key from
  its address and another page sends that key into a sink, the two are confirmed
  together: the writer is opened with the payload, then the reader, and the dialog has to
  open. Such a finding is reported as `dom-execution-chain` with both addresses, loses
  the precondition and counts as verified. A stored source without a writer stays
  conditional: the reports list it in a separate `DOM KOSULLU` section and the summary
  counts it apart from the verified findings. Writer pages skipped by `--resume` are not
  known to the run, so a chain across a resumed run can stay conditional.
- **AngularJS.** Besides the generic constructor payloads, the confirmation tries sandbox
  escapes for the 1.x line and follows custom interpolation symbols
  (`$interpolateProvider.startSymbol('[[')`). Input that already lands inside an
  expression is tested as a bare expression.
  The expression probe also runs on pages without a known framework when the document
  contains `{{`, which covers hand-written template code.
  Array messages (`data[0] === 'ready'`), nested fields (`data.job.code`) and numeric or
  boolean comparisons are part of the shape. A literal that ends in a completion word
  (`...:done`, `...:ready`) is a notice, not an action, and is sent.
- **`window.name` as JSON.** When the page runs `JSON.parse(window.name)`, the fields it
  reads and the values it compares them with are used to build the name.
- **Value that must contain the page's host.** If the scripts look for
  `location.host` inside a value before using it, the canaries are sent with
  `//<host>` appended and the payload keeps that tail
  (`javascript:alert(1)//<host>`).
- **Attribute gadgets.** When injected markup does not run, the `data-*` attributes the
  page's own scripts read (`[data-x]`, `dataset.x`, `getAttribute('data-x')`) are
  collected from the page and its same-origin scripts. A plain element carrying those
  attributes with a script address, code or markup as value is tried; under
  `'strict-dynamic'` the trusted script loads it. Ten page loads at most.
- **DOM clobbering.** Globals the scripts read with a fallback (`window.cfg || {...}`,
  `typeof cfg`) and the properties taken from them are collected. Anchors with that `id`
  and `name` whose `href` is an attacker script address are injected, together with
  `<img name=currentScript src=...>` for bundlers that derive their public path from
  `document.currentScript`. Four page loads at most.
- **Structured parameters.** A query value that is JSON, or base64 of JSON, is decoded;
  each string field gets its own canary and the value is re-encoded, first all fields at
  once and then one field at a time so that fields the page validates keep their
  original value. The finding names the field (`query:state.user.name`).
- **Prototype pollution.** Property names read by the page's scripts are sent as
  `__proto__[name]`, `__proto__.name`, `constructor[prototype][name]` and
  `constructor.prototype.name` in the query and the fragment (appended to a fragment
  that already holds `key=value` pairs); a canary that reaches a sink is confirmed with a payload. One extra page
  load, only on pages whose scripts parse the address, at most three pages per script
  shape and host.
- **Weak origin checks.** A partial string or regular expression compared against
  `event.origin` (`indexOf('//pay.example')`, `endsWith('example.com')`,
  `/^https:\/\/app\.example/`) is turned into an origin an attacker could register and
  used for the message.
- **Content Security Policy.** When a reflected payload lands but does not run and the
  response carries a policy, the confirmation tries what the policy leaves open: a nonce
  that is identical across responses, a missing `base-uri` next to nonce-based scripts,
  `data:`, `https:` or `*` in `script-src`, and same-origin endpoints found during the
  scan that answer with script and reflect a parameter (JSONP). The note says which one
  worked.
- **Timers started by a click.** After the interaction step the confirmation waits for
  timers the click handlers start (up to 2.5 s).
- **Frames without a script context.** A frame that never gets one (for example a
  `javascript:` frame inside a `sandbox` frame) is detected with a 1.2 s probe and left
  out; evaluating in it would block forever.
- **Pages beyond `--taint-pages`.** A page whose inline code or script set has not been
  seen on the host is still traced, up to five times the limit.
- **Clicks stay on the page.** Elements nested in a link or a submit button are clicked so
  that the page's own handlers run, but the link's navigation and the form's submission
  are cancelled afterwards (`javascript:` targets excepted). Every window a page opens on
  its own is closed at once; such a window may run a `javascript:` address but its
  network navigations are aborted. A page therefore cannot pull the browser to other
  sites, submit forms or pile up windows.
- **Watchdog & resume.** If a page job makes no progress for `--stall-limit` seconds the
  browser is killed; with `--state` the process exits 75 and `--resume` continues, the
  stalled job retried once at the end and then skipped permanently. Finished work is never
  repeated. See the state/resume notes under Flags.
- **Process-level watchdog.** With `--state`, if the whole process makes no progress (no
  HTTP request, no page start, no logged event) for `--stall-global` seconds (default
  1800, `0` disables) every thread's stack is written to `takilma-yigini.txt` in the run
  folder and the process exits 75, whatever phase it is in. A second timer that needs no
  Python thread (it fires even while one thread holds the interpreter) dumps the stacks
  and ends the process with code 1 five minutes later. Waiting for memory does not count
  as progress.
- **Unreachable page.** A page whose navigation gets no response is not recorded as
  finished: it is retried once at the end and, if still unreachable, listed under
  unscanned targets.
- **Untried flow.** A source-to-sink flow that was seen but not attacked because the
  per-page try limit was reached is still reported as an unverified DOM lead marked
  `untried`.

---

## Flags reference

**Input & crawl**

- `--get`, `-u URL`, `--urls FILE`, `--crawl [DEPTH]`, `--max-pages N`, `--auto`,
  `--passive`, `--passive-sources wayback,urlscan,otx,crtsh,hackertarget`, `--subdomains`,
  `--scope`, `--exclude`, `--endpoints FILE`.

**Payloads**

- `--payloads FILE`: your own list.
- `--full-payloads`: expanded pool (`xpars/data/payloads_full.txt`, ~4500 vectors, brand
  traces stripped); thorough but slow.
- `--evade`: multiply payloads with encoding variants when a WAF/filter is present.
- WAF-adaptive scouting (on by default, GET parameters only): the fixed payload order is
  sent as before, with its own list and its own 20-consecutive-block cut-off; what the
  scout finds is added after it and never takes a place in that list. From the first
  payload a filter rejects on a host, a second "scout" lane runs next to it and works out
  which part of the payload the filter objects to. Each payload is split into tokens:
  words (`alert`, `javascript`), tag opens (`<svg`), handlers (`onload=`), calls
  (`alert(`), single characters (`<`, `(`, `` ` ``, `%`) and a few generic shapes (any
  tag, any handler, any call). A request that passes clears every token in it; a blocked
  request leaves the tokens that are not yet cleared as suspects. The scout first sends
  up to 8 harmless one-rule probes (`alert`, `<svg>`, `onload=1`, `<xqz>`) to pin the
  rule down, then sends only payloads that the learned rules do not predict to be
  blocked, least suspicious first, and keeps going in what lands. It stops once the
  fixed order has 5 working payloads of its own. The scout lane adds at most 12 blocked
  and 80 total requests per parameter; the block allowance halves for every parameter on
  the host where nothing landed (12, 6, 3, 2), drops to 2 at once when the host blocks
  everything, and comes back as soon as a scout payload passes. A per-host ledger
  (`<state>.defter.json`, reloaded on `--resume`) keeps the learned rules, so later
  parameters start with them; two predicted blocks are re-checked per parameter in case
  the filter changed. The rules learned per host are written to the run log as
  `waf-kural`. After 6 blocks in a row one harmless request tells a payload filter from
  an IP-level block (the gap doubles each time it passes): if that is blocked too, the
  scout stops for the parameter, what was learned from those blocks is undone and
  nothing more is learned there; the fixed order carries on under its own cut-off. A
  host that takes 40 scout blocks in 10 minutes gets no scouting until the window clears
  (with several threads a few requests already in flight can land on top). A 429 or a
  dropped connection is never learned as a rule and does not start the scout. POST,
  JSON, header, cookie and path injection get no scout and no probes. The `--evade`
  mutations are part of both lanes under a filter, among them bracket-free and
  parenthesis-free forms: `javascript:alert%281%29`, `javascript://%0aalert`1``,
  `\u0061lert(1)`, `top.onerror=alert;throw+1`, ``setTimeout`alert\x281\x29` ``,
  `onload=&#97;lert(1)`; the browser check keeps the same form when it swaps in its
  marker, and after 5 blocked checks in a row it tries those forms itself before going
  on with the remaining candidates. Limits: a filter that URL-decodes twice sees through
  the percent forms; a filter that scores combinations instead of single patterns is
  only learned as "this exact combination is blocked"; a block page served with 200 is
  not recognised as a block; rules are kept per host, so a rule that only one path or
  parameter has is assumed for the whole host until a payload passes.
  `--no-family-order` turns the scout off.
- `--taint-pages N` (default 40 per host, 0 = unlimited) caps how many pages get the
  run-time DOM trace. The first N pages of a host are taken in crawl order as before.
  On top of them, up to N/2 more pages per host are traced from what the cap would have
  dropped: first pages where the static pass saw a source or sink, then the first page
  of every script set not traced yet. The console prints how many pages the cap left
  untraced.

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

- `ozet.md`: command, commit, duration, request/status counts, the distribution of
  per-parameter decisions, and **near misses**: parameters that reflected and carried a raw
  `<`/quote yet produced no finding, budget-exhausted parameters, WAF blocks, findings
  detected but not browser-verified, DOM flows seen but not confirmed.
- `olaylar.jsonl`: per-parameter decision and reason (`bulgu`, `yansima-yok`,
  `yansidi-kirilma-yok`, `waf-taban-engeli`, `kapali-sayfa`, …), context, surviving
  characters, payloads sent, response excerpt; every browser confirmation; every DOM page's
  source/sink/escape/result trace; errors.
- `istekler.jsonl`: every HTTP request (method, URL, status, time, bytes); `B-` lines are
  responses the browser received.
- `konsol.txt`, `sonuc.json`, `hatalar.log`, `calisma.json` (version, pid, state).
- Cookie, `Authorization` and token/password-named parameter values are masked with `***`.

### Feedback across runs

`python -m xpars.feedback <runs-folder> [more folders] [-o OUT]` reads every run record
under the given folders and writes `GERI_BESLEME.md` and `geri_besleme.json`: health per
code version (runs, hard deaths, DOM pages, stalls per 100 pages, pages per run), where
the browser stalled (from the stack dumps), and development candidates grouped into
classes with a count, the number of hosts, up to three examples and a command to retry
each one. Classes are ranked by weight times hosts; a reflection that kept raw special
characters without a finding and a DOM flow that was seen but not triggered rank highest,
because those are the likeliest missed vulnerabilities. The same item seen in several
restarts is counted once.

`python -m xpars.feedback hukum --url U --param P --hukum tp|fp|belirsiz [--not TEXT]`
appends a manual verdict to `~/.xpars/hukumler.jsonl` (`--defter` changes the file); the
report then shows true and false positives per context and detection method.

---

## Header and upload entry points

- **Referer query.** Besides the plain `Referer` value, one probe sends a referrer whose
  query carries the payload in the usual search parameter names (`q`, `s`, `search`,
  `utm_*`, ...). A page that prints the search term its visitor came with is reachable
  from an attacker page with `referrer` policy `unsafe-url`, so the finding is `high`.
- **Stored header values.** If a header payload does not run in the response that
  carried it, the page is loaded once more without the header. Execution there means
  the value was stored and is shown to other visitors (`stored-header-execution`).
- **Header split to body.** When `--crlf` finds that a parameter can end a response
  header line, a second finding is made whose payload ends the headers, sets
  `Content-Type: text/html` and writes markup into the body; the browser confirms it.
- **File names.** `<input type=file>` fields of POST forms are scanned by sending a small
  text file whose name is the payload. The browser repeats the upload with an in-memory
  file of that name.
- **Hints in HTML comments.** `name=value` pairs found in comments (`<!-- debug=1 -->`)
  are added to the page's URL during `--discover` and the result is scanned again.

## Forms, filters and chained flows

- **Form filling.** Fields are filled with a value that fits them: the `pattern` or
  `placeholder` when present, otherwise a sample for the input type (e-mail, phone,
  number, URL, date). `select` and radio fields are sent with each of their options
  (at most 6 per field, 8 combinations per form), because a server often prints a
  free-text field only for one choice. Hidden fields and tokens are read again from
  the form's page right before the form is scanned (one extra GET per form).
- **Multi-step forms.** When a submitted value is only carried forward (hidden field,
  encoded), the next form in the response is submitted with it, up to 3 steps. The
  finding records `form_chain` and the browser replays the same steps.
- **Values that must keep a format.** When the server rejects the probe (400, 404, 409,
  412, 415, 422 or 500) but
  accepts the original value, the payload is placed around the original value
  (`value@payload`, new line, prefix, suffix).
- **Characters deleted after the check.** If one character is removed from the value
  after the filter ran, it is placed inside the keywords the filter looks for
  (`<scr_ipt>`, `<_script`), so the filter sees no keyword and the page gets one
  (`char-drop-bypass`). A URL scheme that is removed once is nested
  (`javasjavascript:cript:`).
- **Cache.** Header, cookie and referrer probes carry a cache-buster parameter (`xpcb`),
  so a shared cache cannot hide the reflection. A header finding that still runs when
  the same address is loaded without the header is reported as
  `cache-poisoning-execution`. A header or cookie finding without such a carrier is
  `browser-execution-conditional` (`[XSS-KOSULLU]`, `medium`): the script ran, but the
  attacker needs a way to set that header in the victim's browser.
- **Sandboxed frames.** Script that only ran in a frame with an opaque origin
  (`sandbox` without `allow-same-origin`) is not counted as confirmed; the finding
  keeps `sandboxed: true`.
- **Stored values.** `--stored` first sends one plain marker per parameter and looks
  for it on the other pages, with the same cookie jar, so a value kept in a cookie or
  session and printed elsewhere is seen too. Payloads are then sent only to the
  parameters whose marker came back (at most 12 flows), and each one is checked on the
  page that printed it.
- **Same-origin script gadgets.** A GET endpoint that answers with JavaScript and
  writes a parameter into it is remembered. It is used as `<script src>` on pages whose
  CSP allows `'self'`, and through `../` when a page builds a script path from a
  parameter (`/static/lang/` + value + `.js`).
- **XML documents.** For `application/xml` and similar answers, well-formed payloads
  with the XHTML namespace are tried first
  (`<x:script xmlns:x="http://www.w3.org/1999/xhtml">`).
- **Firewalls that drop the connection.** A navigation that gets no answer at all
  counts as blocked. When most candidates are blocked, payloads with rarely filtered
  event handlers (`ontoggle`, `onanimationstart`, ...) are tried with `confirm` and
  `prompt` as well.

## DOM flows behind a trigger

Besides flows that run on load, the tracer scrolls the page (IntersectionObserver and
scroll listeners), waits for timers started by a click, fires `hashchange` with the
prefix the page expects (`#ay-...`), follows `import()` of a parameter, puts query
parameters into the referrer address, and sends string messages in the shape the
`message` handler splits (`command|value`). A static source-to-sink hint that the
tracer could not follow with a plain marker gets a bounded blind try (3 payloads per
source), because some sinks only react to markup-shaped input (old jQuery selectors).
During `--discover`, parameter names are also mined from up to 4 same-origin external
scripts per page, including names built by joining strings.

## Safety

- `--scope` allowlist, `--exclude` denylist. `europa.eu` and `unesco.org` are refused by
  default.
- Form submission in `--stored` can create records or emails on the target; `--no-post`
  avoids all POST/JSON form submission and also puts the browser in read-only mode: every
  request a page makes with a method other than GET, HEAD or OPTIONS (a clicked button, a
  submitted form, a message listener, a script on load) is aborted before it leaves.
- The tool injects dialog-based proof-of-concept payloads only; it does not carry
  out-of-tool exfiltration or external-script vectors. The `xpars-origin.invalid`
  addresses used for script-address sinks are answered inside the local browser.
- Blocked answers (403, 406, 429, 503, a recognised block page, a dropped connection or a
  timeout) slow the scan down where they happen. Three in a row on one path double the
  pause between requests to that path (0.5 s base, up to eight times) while the rest of
  the host keeps its speed, so one endpoint that drops every payload cannot stall the
  whole host. When an unbroken run of blocks spans three different paths, the whole host
  is slowed the same way. Each level steps back after 120 s without a block. `--no-adapt`
  turns this off.
- A `429` is treated as a rate limit, not as a filter: the request is retried after the
  server's `Retry-After` (capped at 60 s; without the header after 1, 2, 5 and 15 s) and
  every thread talking to that host waits with it. A host that still answers `429` after
  two full rounds is no longer waited on until it has answered five requests in a row
  normally.
- If the scan is killed, the browser processes die with it (Windows Job Object), so an
  interrupted run cannot leave browsers behind.

Flags are aligned with xss0r where they overlap: `--get`, `--urls`, `--payloads`,
`--shuffle`, `--clear`, `-t/--threads`, `--delay`, `--timeout`, `--blind`, `-H/--header`,
`--cookie`, `--user-agent`, `--scope`, `--exclude`, `-o/--output`.

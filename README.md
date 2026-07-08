# HTML-Injector

Automated HTML Injection Vulnerability Scanner \& Security Assessment Framework.

**Disclaimer:** For authorized security testing only. Unauthorized use may violate applicable laws.

\---

## Installation

```bash
cd HTML-Injector
pip install -r requirements.txt
pip install -e .
html-injector --help
```

\---

## Usage

```bash
html-injector https://example.com
html-injector https://example.com -v
html-injector https://example.com -c "PHPSESSID=abc123" --waf-fingerprint
html-injector https://example.com --max-depth 5 --dict-brute --concurrency 25
html-injector https://example.com --attack-headers --attack-cookies --smart-fuzz
html-injector https://example.com -o results.html --db-save
```

### Options

|Option|Description|Default|
|-|-|-|
|`target`|Target URL|required|
|`-c, --cookie STR`|Session cookie string|—|
|`--cookie-file FILE`|Cookie file (Netscape/JSON)|—|
|`-b, --bearer TOKEN`|Bearer token|—|
|`--auth-header VAL`|Custom Authorization header|—|
|`-H, --header K:V`|Custom HTTP header (repeatable)|—|
|`-A, --user-agent STR`|User-Agent override|random|
|`-p, --proxy URL`|Proxy URL|—|
|`--timeout N`|Request timeout (seconds)|30|
|`--delay N`|Delay between requests|0.0|
|`--max-depth N`|Crawl depth|3|
|`--max-pages N`|Max pages to crawl|300|
|`--concurrency N`|Max concurrent requests|15|
|`--include REGEX`|Include URL pattern (repeatable)|—|
|`--exclude REGEX`|Exclude URL pattern (repeatable)|—|
|`--dict-brute`|Brute-force hidden paths|false|
|`--waf-fingerprint`|Detect WAF before scanning|false|
|`--attack-headers`|Test HTTP headers for injection|false|
|`--attack-cookies`|Test cookies for injection|false|
|`--smart-fuzz`|Smart payload mutation engine|false|
|`--rate-limit RPM`|Rate limit (requests/minute)|—|
|`--retry N`|Retry count|2|
|`--payload-min-confidence LVL`|Min payload confidence|—|
|`--payload-category CAT`|Payload category filter (repeatable)|—|
|`--payload-count N`|Max payloads to use|all|
|`-o, --output FILE`|Save results (auto-format by extension)|—|
|`--db-save`|Save scan to local database|false|
|`--db-name NAME`|Scan name for database|target URL|
|`-v, --verbose`|Verbose output|false|
|`--debug`|Debug output|false|
|`--no-color`|Disable colors|false|

\---

## Features

* **50,000+ payloads** — 27 categories: basic HTML, script, events, img, anchor, iframe, SVG, MathML, CSS, form, meta, embed, protocol, encoded, null byte, unicode, WAF bypass, polyglot, SSI, XML, template, HTML5, breakout, details, media, XSS contexts
* **Async BFS crawler** — robots.txt/sitemap.xml parsing, SPA JS link extraction, dictionary brute-force of 100+ common paths
* **Multi-vector testing** — GET parameters, POST form fields, HTTP headers, cookies
* **WAF detection** — 17+ WAFs: Cloudflare, AWS WAF, ModSecurity, Imperva, F5, Akamai, Barracuda, Sucuri, Wordfence, Citrix, Palo Alto, Comodo, Fortinet, Radware, DenyAll, Airlock, Safe3
* **Smart fuzzing** — context-aware payload mutation based on response analysis
* **Rate limiting** — configurable requests/minute throttle
* **Retry with backoff** — automatic retry on transient failures
* **SQLite database** — persistent scan history, comparison, false-positive marking, JSON export
* **Rich reports** — HTML (styled with executive summary), JSON, Markdown, CSV
* **Deep findings** — each vulnerability shows: payload used, confidence, impact, evidence
* **Impact summary** — final report groups findings by risk category
* **Animated CLI** — real-time braille spinner, color-coded output

## Requirements

* Python 3.8+
* aiohttp, beautifulsoup4, lxml

## License

MIT


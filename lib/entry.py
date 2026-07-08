"""
HTML-Injector CLI entry point.
Usage: html-injector <target> [options]
"""
from __future__ import annotations
import argparse, asyncio, sys
from typing import List, Optional
from lib.config import ScanConfig, parse_cookie_string, load_cookie_file
from lib.scanner.engine import Scanner
from lib.output import Display

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="html-injector",
        description="Automated HTML Injection Vulnerability Scanner",
        epilog="DISCLAIMER: For authorized security testing only.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("target", nargs="?", help="Target URL")
    p.add_argument("-c","--cookie", metavar="STR", help="Session cookie string")
    p.add_argument("--cookie-file", metavar="FILE", help="Cookie file (Netscape/JSON)")
    p.add_argument("-b","--bearer", metavar="TOKEN", help="Bearer token")
    p.add_argument("--auth-header", metavar="VAL", help="Custom Authorization header")
    p.add_argument("-H","--header", action="append", metavar="K:V", help="Custom header")
    p.add_argument("-A","--user-agent", metavar="STR", help="User-Agent override")
    p.add_argument("-p","--proxy", metavar="URL", help="Proxy URL")
    p.add_argument("--timeout", type=int, default=30, metavar="N", help="Timeout (30)")
    p.add_argument("--delay", type=float, default=0.0, metavar="N", help="Delay (0.0)")
    p.add_argument("--max-depth", type=int, default=3, metavar="N", help="Crawl depth (3)")
    p.add_argument("--max-pages", type=int, default=300, metavar="N", help="Max pages (300)")
    p.add_argument("--concurrency", type=int, default=15, metavar="N", help="Concurrency (15)")
    p.add_argument("--include", action="append", metavar="REGEX", help="Include pattern")
    p.add_argument("--exclude", action="append", metavar="REGEX", help="Exclude pattern")
    p.add_argument("--dict-brute", action="store_true", help="Brute-force hidden paths")
    p.add_argument("--waf-fingerprint", action="store_true", help="Detect WAF before scanning")
    p.add_argument("--attack-headers", action="store_true", help="Test HTTP headers for injection")
    p.add_argument("--attack-cookies", action="store_true", help="Test cookies for injection")
    p.add_argument("--smart-fuzz", action="store_true", help="Smart payload mutation engine")
    p.add_argument("--rate-limit", type=int, metavar="RPM", help="Rate limit (req/min)")
    p.add_argument("--retry", type=int, default=2, metavar="N", help="Retry count (2)")
    p.add_argument("--payload-min-confidence", choices=["Low","Medium","High","Confirmed"], help="Min payload confidence")
    p.add_argument("--payload-category", dest="pcats", action="append", metavar="CAT", help="Payload category filter")
    p.add_argument("--payload-count", type=int, metavar="N", help="Max payloads to use")
    p.add_argument("-o","--output", metavar="FILE", help="Save results (auto-format by extension)")
    p.add_argument("--db-save", action="store_true", help="Save scan to local database")
    p.add_argument("--db-name", metavar="NAME", help="Scan name for database")
    p.add_argument("-v","--verbose", action="store_true", help="Verbose output")
    p.add_argument("--debug", action="store_true", help="Debug output")
    p.add_argument("--no-color", action="store_true", help="Disable colors")
    return p

def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.target:
        parser.print_help()
        print("\n  [✗] Target URL required\n")
        return 1

    cfg = ScanConfig()
    cfg.target = args.target
    cfg.timeout = args.timeout
    cfg.delay = args.delay
    cfg.concurrency = args.concurrency
    cfg.max_depth = args.max_depth
    cfg.max_pages = args.max_pages
    cfg.verbose = args.verbose
    cfg.debug = args.debug
    cfg.no_color = args.no_color
    cfg.dict_brute = args.dict_brute
    cfg.waf_fingerprint = args.waf_fingerprint
    cfg.attack_headers = args.attack_headers
    cfg.attack_cookies = args.attack_cookies
    cfg.smart_fuzz = args.smart_fuzz
    cfg.retry = args.retry
    cfg.payload_min_confidence = args.payload_min_confidence
    cfg.payload_max_count = args.payload_count
    cfg.payload_categories = args.pcats
    cfg.output_file = args.output
    cfg.save_db = args.db_save
    cfg.db_name = args.db_name
    if args.rate_limit:
        cfg.rate_limit = args.rate_limit
    if args.header:
        for h in args.header:
            if ":" in h:
                k,_,v = h.partition(":")
                cfg.custom_headers[k.strip()] = v.strip()
    if args.user_agent:
        cfg.user_agent = args.user_agent
    if args.proxy:
        cfg.proxy = args.proxy
    if args.include:
        cfg.include_patterns = args.include
    if args.exclude:
        cfg.exclude_patterns = args.exclude
    if args.cookie:
        cfg.cookies = parse_cookie_string(args.cookie)
    if args.cookie_file:
        try:
            cfg.cookies.update(load_cookie_file(args.cookie_file))
        except Exception as e:
            print(f"  [✗] Cookie error: {e}", file=sys.stderr)
            return 1
    if args.bearer:
        cfg.bearer_token = args.bearer
    if args.auth_header:
        cfg.auth_header = args.auth_header
    if cfg.concurrency < 1:
        print("  [✗] Concurrency >= 1")
        return 1
    if cfg.max_depth < 1:
        print("  [✗] Depth >= 1")
        return 1

    dpy = Display(cfg)
    scanner = Scanner(cfg, dpy)
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    try:
        return asyncio.run(scanner.run())
    except KeyboardInterrupt:
        print("\n  [!] Interrupted\n")
        return 130

if __name__ == "__main__":
    sys.exit(main())

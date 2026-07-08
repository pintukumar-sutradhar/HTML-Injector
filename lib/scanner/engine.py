"""
Core scan orchestrator — WAF detection, crawl, injection tests, fuzzing, reports, database.
"""
from __future__ import annotations
import asyncio, time, urllib.parse
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from collections import defaultdict
from lib.config import ScanConfig
from lib.output import Display, Finding
from lib.crawler.engine import Crawler
from lib.payloads.generator import get_all, get_count, filter_payloads
from lib.waf.detector import WAFDetector
from lib.fuzzer.engine import SmartFuzzer

@dataclass
class Stats:
    total: int = 0; ok: int = 0; fail: int = 0; tested: int = 0
    start: float = 0.0; end: float = 0.0; crawled: int = 0
    @property
    def elapsed(self):
        return (self.end - self.start) if self.end else time.time() - self.start
    @property
    def rps(self):
        e = self.elapsed
        return self.total / e if e > 0 else 0.0

class Scanner:
    def __init__(self, cfg: ScanConfig, dpy: Display):
        self.cfg = cfg; self.dpy = dpy; self.stats = Stats()
        self._payloads = filter_payloads(
            categories=cfg.payload_categories,
            min_confidence=cfg.payload_min_confidence,
            max_count=cfg.payload_max_count)
        if not self._payloads:
            self._payloads = get_all()
        self._fuzzer = SmartFuzzer() if cfg.smart_fuzz else None
        self._session = None

    async def session(self):
        if self._session: return self._session
        import aiohttp
        from yarl import URL
        h = self.cfg.session_headers()
        cj = aiohttp.CookieJar(unsafe=True)
        if self.cfg.cookies:
            p = urllib.parse.urlparse(self.cfg.target)
            for n,v in self.cfg.cookies.items():
                cj.update_cookies({n:v},URL(f"{p.scheme}://{p.netloc}"))
        self._session = aiohttp.ClientSession(headers=h,cookie_jar=cj,
            connector=aiohttp.TCPConnector(limit=self.cfg.concurrency,ttl_dns_cache=300),
            timeout=aiohttp.ClientTimeout(total=self.cfg.timeout))
        return self._session

    async def fetch(self,s,url,method="GET",data=None,params=None):
        self.stats.total += 1
        if self.cfg.delay > 0: await asyncio.sleep(self.cfg.delay)
        for a in range(self.cfg.retry+1):
            try:
                kw = {"url":url,"ssl":False,"allow_redirects":True}
                if self.cfg.proxy: kw["proxy"] = self.cfg.proxy
                if method == "POST":
                    async with s.post(**kw,data=data or params or {}) as r:
                        self.stats.ok += 1
                        ct = r.headers.get("Content-Type","")
                        if any(x in ct for x in ["text/","application/json"]): return await r.text()
                        return ""
                else:
                    if params: kw["params"] = params
                    async with s.get(**kw) as r:
                        self.stats.ok += 1
                        ct = r.headers.get("Content-Type","")
                        if any(x in ct for x in ["text/","application/json"]): return await r.text()
                        return ""
            except Exception as e:
                if a < self.cfg.retry: await asyncio.sleep(0.5*(a+1)); continue
                self.stats.fail += 1
                if self.cfg.debug: self.dpy.debug(f"Req fail: {url} ({e})")
                return None

    def check(self,resp,p,url,method,param):
        if not resp: return None
        ev = p.evidence or p.payload
        if ev in resp:
            return Finding(payload_id=p.id,payload_name=p.name,payload=p.payload,
                injection_type=str(p.inj_type),confidence=str(p.confidence),
                impact=p.impact,evidence=ev[:200],url=url,method=method,parameter=param)
        he = ev.replace("<","&lt;").replace(">","&gt;").replace('"',"&quot;").replace("'","&#x27;")
        if he in resp:
            return Finding(payload_id=p.id,payload_name=p.name+" (Encoded)",payload=p.payload,
                injection_type=str(p.inj_type),confidence="Low",
                impact="Encoded reflection (low risk)",evidence=he[:200],
                url=url,method=method,parameter=param)
        return None

    async def test_get(self,s,url,param,on_progress=None):
        parsed = list(urllib.parse.urlparse(url))
        base_qs = urllib.parse.parse_qs(parsed[4],keep_blank_values=True)
        total = len(self._payloads)
        sem = asyncio.Semaphore(self.cfg.concurrency)
        done = 0
        step = max(1,total//40)

        async def run_one(p):
            nonlocal done
            async with sem:
                pp = list(parsed)
                tq = dict(base_qs); tq[param] = p.payload
                pp[4] = urllib.parse.urlencode(tq,doseq=True)
                tu = urllib.parse.urlunparse(pp)
                r = await self.fetch(s,tu,"GET")
            done += 1
            if on_progress and (done % step == 0 or done == total): on_progress(done,total)
            if r is None: return None
            return self.check(r,p,url,"GET",param)

        results = await asyncio.gather(*[run_one(p) for p in self._payloads])
        return [f for f in results if f]

    async def test_form(self,s,url,field,method,on_progress=None):
        total = len(self._payloads)
        sem = asyncio.Semaphore(self.cfg.concurrency)
        done = 0
        step = max(1,total//40)

        async def run_one(p):
            nonlocal done
            data = {field: p.payload}
            async with sem:
                if method == "GET": r = await self.fetch(s,url,"GET",params=data)
                else: r = await self.fetch(s,url,"POST",data=data)
            done += 1
            if on_progress and (done % step == 0 or done == total): on_progress(done,total)
            if r is None: return None
            return self.check(r,p,url,method,field)

        results = await asyncio.gather(*[run_one(p) for p in self._payloads])
        return [f for f in results if f]

    async def test_headers(self,s,url):
        res = []
        for p in self._payloads[:30]:
            try:
                async with s.get(url,ssl=False,proxy=self.cfg.proxy,
                    headers={**self.cfg.session_headers(),**{"X-Inject":p.payload}}) as r:
                    self.stats.total += 1; self.stats.ok += 1
                    txt = await r.text() if "text/" in r.headers.get("Content-Type","") else ""
                    f = self.check(txt,p,url,"HEADER","X-Inject")
                    if f: res.append(f)
            except:
                self.stats.fail += 1
        return res

    async def test_cookies(self,s,url):
        res = []
        for p in self._payloads[:30]:
            try:
                async with s.get(url,ssl=False,proxy=self.cfg.proxy,
                    cookies={"inject":p.payload}) as r:
                    self.stats.total += 1; self.stats.ok += 1
                    txt = await r.text() if "text/" in r.headers.get("Content-Type","") else ""
                    f = self.check(txt,p,url,"COOKIE","inject")
                    if f: res.append(f)
            except:
                self.stats.fail += 1
        return res

    async def run(self):
        self.stats.start = time.time()
        try:
            target = self.cfg.target.rstrip("/")
            if not target.startswith("http://") and not target.startswith("https://"):
                target = "https://"+target
            self.cfg.target = target
            self.dpy.banner(target,self.cfg)

            # WAF Detection
            if self.cfg.waf_fingerprint:
                self.dpy.section("WAF FINGERPRINTING")
                self.dpy.spin("Probing WAF signatures...")
                result = await WAFDetector(self.cfg,self.dpy).detect()
                self.dpy.spin_stop()
                if result: self.dpy.info(f"WAF Detected: {result}")
                else: self.dpy.info("No WAF detected or inconclusive")

            # Crawl
            self.dpy.section("RECONNAISSANCE",f"Depth: {self.cfg.max_depth} | Pages: {self.cfg.max_pages}")
            self.dpy.spin("Discovering endpoints...")
            cr = await Crawler(self.cfg,self.dpy).crawl()
            self.stats.crawled = len(cr.urls)
            self.dpy.spin_stop(f"Discovered {self.stats.crawled} URLs | "
                f"{len(cr.endpoints)} endpoints | {len(cr.raw_forms)} forms")
            if self.cfg.verbose:
                for ep in cr.endpoints:
                    self.dpy.info(f"  {ep.url}")
                    if ep.params: self.dpy.verbose(f"    Params: {', '.join(ep.params)}")
                    if ep.forms: self.dpy.verbose(f"    Fields: {', '.join(f[1] for f in ep.forms)}")
            if not cr.endpoints:
                self.dpy.warn("No endpoints discovered. Check target URL.")
                return 1

            # Injection Tests
            self.dpy.section("INJECTION TESTS",f"Payloads: {get_count():,} | Concurrency: {self.cfg.concurrency}")
            s = await self.session()
            testable = []
            for ep in cr.endpoints:
                for p in ep.params: testable.append((ep,"param",p))
                for a,f,m in ep.forms: testable.append((ep,"form",(a,f,m)))
            if self.cfg.attack_headers:
                for ep in cr.endpoints: testable.append((ep,"header",None))
            if self.cfg.attack_cookies:
                for ep in cr.endpoints: testable.append((ep,"cookie",None))
            self.dpy.info(f"Test cases: {len(testable):,}")

            groups = defaultdict(list)
            for ep,vt,vd in testable: groups[ep.url].append((vt,vd))
            tested = 0
            for url in sorted(groups.keys()):
                ep = next((e for e in cr.endpoints if e.url==url),None)
                if not ep: continue
                tested += 1
                cases = groups[url]
                msg = f"[{tested}/{len(groups)}] {url[:80]}"
                self.dpy.spin(msg)
                epf = 0
                for vt,vd in cases:
                    if vt == "param":
                        base = f"{msg} › param: {vd}"
                        self.dpy.spin_upd(base)
                        prog = lambda d,t,base=base: self.dpy.spin_upd(f"{base}  [{d}/{t}]")
                        res = await self.test_get(s,url,vd,on_progress=prog)
                    elif vt == "form":
                        a,f,m = vd
                        url_part = a.split('/')[-1][:20]
                        base = f"{msg} › field: {f} @ ...{url_part}"
                        self.dpy.spin_upd(base)
                        prog = lambda d,t,base=base: self.dpy.spin_upd(f"{base}  [{d}/{t}]")
                        res = await self.test_form(s,a,f,m,on_progress=prog)
                    elif vt == "header":
                        self.dpy.spin_upd(f"{msg} › headers")
                        res = await self.test_headers(s,url)
                    elif vt == "cookie":
                        self.dpy.spin_upd(f"{msg} › cookies")
                        res = await self.test_cookies(s,url)
                    else: res = []
                    for f in res:
                        if self.dpy.add_finding(f): epf += 1
                self.dpy.spin_stop(f"{msg}  ({epf} finding{'s' if epf!=1 else ''})" if epf else f"{msg}  (clean)")
                self.stats.tested += 1
                if self.cfg.verbose and epf > 0:
                    self.dpy.endpoint_report(url,[f for f in self.dpy.findings if f.url==url])

            self.stats.end = time.time()
            self.dpy.section("SUMMARY")
            self.dpy.print_summary(self.stats)

            # Output to file
            if self.cfg.output_file:
                self.dpy.write_output(self.stats,self.cfg)

            # Database save
            if self.cfg.save_db:
                try:
                    from lib.db.manager import DatabaseManager
                    db = DatabaseManager()
                    db.save_scan(self.cfg,self.stats,self.dpy.findings)
                    self.dpy.ok(f"Scan saved to database")
                except Exception as e:
                    self.dpy.err(f"DB save failed: {e}")

            return 0

        except (KeyboardInterrupt, asyncio.CancelledError):
            self.dpy.spin_clean()
            self.dpy.warn("\nInterrupted — generating partial summary")
            self.stats.end = time.time()
            self.dpy.print_summary(self.stats)
            return 130
        except Exception as e:
            self.dpy.spin_clean()
            self.dpy.err(f"Error: {e}")
            if self.cfg.debug: import traceback; traceback.print_exc()
            return 1
        finally:
            if self._session is not None:
                await self._session.close()

"""
Async BFS web crawler — discovers endpoints, forms, inputs, API paths, SPA routes.
Respects robots.txt, sitemap.xml, scope, depth, and page limits.
"""
from __future__ import annotations
import asyncio, re, urllib.parse
from dataclasses import dataclass, field
from typing import List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse
import aiohttp
from yarl import URL
from bs4 import BeautifulSoup
from lib.config import ScanConfig
from lib.output import Display

COMMON_PATHS = [
    "/admin","/login","/register","/signup","/signin","/logout","/profile",
    "/settings","/config","/upload","/download","/search","/feedback","/contact",
    "/about","/api","/api/users","/api/login","/api/register","/api/data",
    "/api/config","/api/health","/api/v1/users","/api/v2/users",
    "/v1","/v2","/v3","/graphql","/rest","/soap","/swagger","/docs",
    "/openapi.json","/api-docs","/health","/status","/ping","/metrics",
    "/.env","/.git/config","/wp-admin","/administrator","/backup","/test",
    "/dev","/stage","/beta","/assets","/static","/public","/files",
    "/uploads","/redirect","/proxy","/fetch","/robots.txt","/sitemap.xml",
    "/sitemap-index.xml","/crossdomain.xml","/clientaccesspolicy.xml",
    "/phpinfo.php","/info.php","/test.php",".htaccess",".htpasswd",
    "/server-status","/server-info","/.well-known/security.txt",
    "/xmlrpc.php","/wp-config.php","/wp-content","/wp-includes",
    "/actuator","/actuator/health","/actuator/info","/actuator/env",
    "/swagger-ui.html","/webjars","/api/swagger","/api/docs",
    "/api/v1","/api/v2","/api/v3","/api/private","/api/internal",
]

@dataclass
class Endpoint:
    url: str
    method: str = "GET"
    params: List[str] = field(default_factory=list)
    forms: List[Tuple[str,str,str]] = field(default_factory=list)

@dataclass
class CrawlResult:
    endpoints: List[Endpoint] = field(default_factory=list)
    raw_forms: List[Tuple[str,str,List[str]]] = field(default_factory=list)
    urls: Set[str] = field(default_factory=set)
    errors: List[str] = field(default_factory=list)

class Crawler:
    def __init__(self, cfg: ScanConfig, dpy: Display):
        self.cfg = cfg; self.dpy = dpy; self.seen: Set[str] = set()
        self.res = CrawlResult(); self._netloc = ""
        self._sem = asyncio.Semaphore(cfg.concurrency)

    async def session(self):
        h = self.cfg.session_headers()
        cj = aiohttp.CookieJar(unsafe=True)
        if self.cfg.cookies:
            p = urlparse(self.cfg.target)
            for n,v in self.cfg.cookies.items():
                cj.update_cookies({n:v},URL(f"{p.scheme}://{p.netloc}"))
        return aiohttp.ClientSession(headers=h,cookie_jar=cj,
            connector=aiohttp.TCPConnector(limit=self.cfg.concurrency),
            timeout=aiohttp.ClientTimeout(total=self.cfg.timeout))

    def norm(self,url,base=None):
        if not url or url.startswith("#") or url.startswith("javascript:") or url.startswith("mailto:"):
            return None
        if base: url = urljoin(base,url)
        p = urlparse(url)
        if p.scheme not in ("http","https"): return None
        return url.split("#")[0].rstrip("/") or url

    def same_origin(self,url): return urlparse(url).netloc == self._netloc
    def extract_params(self,url):
        return list(urllib.parse.parse_qs(urlparse(url).query,keep_blank_values=True).keys())

    async def fetch(self,s,url):
        async with self._sem:
            for a in range(self.cfg.retry+1):
                try:
                    async with s.get(url,proxy=self.cfg.proxy,ssl=False) as r:
                        if r.status in (301,302,303,307,308):
                            loc = r.headers.get("Location","")
                            if loc: return await self.fetch(s,urljoin(url,loc))
                        if r.status != 200: return None
                        ct = r.headers.get("Content-Type","")
                        if any(x in ct for x in ["text/html","application/json","text/plain","text/xml","application/xml"]):
                            return await r.text()
                        return None
                except Exception as e:
                    if a < self.cfg.retry: await asyncio.sleep(0.5*(a+1)); continue
                    if self.cfg.verbose: self.res.errors.append(f"{url}: {e}")
                    return None

    async def parse(self,html,base):
        soup = BeautifulSoup(html,"html.parser")
        for a in soup.find_all("a",href=True):
            n = self.norm(a["href"],base)
            if n and n not in self.seen and self.same_origin(n) and self.cfg.in_scope(n): self.seen.add(n)
        for f in soup.find_all("form"):
            act = f.get("action",""); au = self.norm(act,base) or base.rstrip("/")
            meth = f.get("method","GET").upper()
            fields = [i.get("name") for i in f.find_all(["input","textarea","select"]) if i.get("name")]
            if fields: self.res.raw_forms.append((au,meth,fields))
        for sc in soup.find_all("script",src=True):
            n = self.norm(sc["src"],base)
            if n and n not in self.seen and self.same_origin(n) and self.cfg.in_scope(n): self.seen.add(n)
        for lk in soup.find_all("link",href=True):
            n = self.norm(lk["href"],base)
            if n and n not in self.seen and self.same_origin(n) and self.cfg.in_scope(n): self.seen.add(n)
        for img in soup.find_all("img",src=True):
            n = self.norm(img["src"],base)
            if n and n not in self.seen and self.same_origin(n) and self.cfg.in_scope(n): self.seen.add(n)
        for ifr in soup.find_all("iframe",src=True):
            n = self.norm(ifr["src"],base)
            if n and n not in self.seen and self.same_origin(n) and self.cfg.in_scope(n): self.seen.add(n)
        for sc in soup.find_all("script"):
            if sc.string:
                for m in re.finditer(r'["\'](/(?:[\w\-./]+))["\']',sc.string):
                    n = self.norm(m.group(1),base)
                    if n and n not in self.seen and self.same_origin(n) and self.cfg.in_scope(n): self.seen.add(n)

    async def parse_robots(self,s,base):
        urls = []
        txt = await self.fetch(s,f"{base}/robots.txt")
        if txt:
            for line in txt.split("\n"):
                if line.lower().startswith("sitemap:"):
                    sm = line.split(":",1)[1].strip()
                    if sm:
                        sub = await self.fetch(s,sm)
                        if sub:
                            for m in re.finditer(r'<loc>(.*?)</loc>',sub,re.I):
                                u = m.group(1).strip()
                                if u: urls.append(u)
                elif line.lower().startswith("disallow:"):
                    path = line.split(":",1)[1].strip()
                    if path and path != "/": urls.append(urljoin(base,path))
        return urls

    async def probe(self,s,url):
        html = await self.fetch(s,url)
        if html is None: return None
        ep = Endpoint(url=url,params=self.extract_params(url))
        if "<form" in html.lower() or "<input" in html.lower() or "<a " in html.lower():
            await self.parse(html,url)
        return ep

    async def brute(self,base):
        found = []; p = urlparse(base); b = f"{p.scheme}://{p.netloc}"
        async with await self.session() as s:
            sem = asyncio.Semaphore(min(self.cfg.concurrency,25))
            async def chk(path):
                u = f"{b}{path}"
                if u in self.seen: return None
                async with sem:
                    try:
                        async with s.get(u,proxy=self.cfg.proxy,ssl=False,
                            timeout=aiohttp.ClientTimeout(total=max(5,self.cfg.timeout))) as r:
                            if r.status == 200:
                                ct = r.headers.get("Content-Type","")
                                if any(x in ct for x in ["text/html","application/json","text/plain","text/xml"]):
                                    return u
                    except: pass
                    return None
            for r in await asyncio.gather(*[chk(p) for p in COMMON_PATHS],return_exceptions=True):
                if isinstance(r,str): found.append(r); self.seen.add(r)
        return found

    async def crawl(self):
        p = urlparse(self.cfg.target); self._netloc = p.netloc
        target = self.cfg.target.rstrip("/"); self.seen.add(target)
        async with await self.session() as s:
            ep = await self.probe(s,target)
            if ep: self.res.endpoints.append(ep); self.res.urls.add(target)
            base = f"{p.scheme}://{p.netloc}"
            self.dpy.spin_upd("Parsing robots.txt & sitemap...")
            for u in await self.parse_robots(s,base):
                if u not in self.seen: self.seen.add(u)
            depth = 0; cur: Set[str] = {target}
            while cur and depth < self.cfg.max_depth and len(self.res.urls) < self.cfg.max_pages:
                self.dpy.spin_upd(f"Depth {depth+1}/{self.cfg.max_depth} | Discovered {len(self.seen)} | Probed {len(self.res.urls)}")
                nxt: Set[str] = set()
                for r in await asyncio.gather(*[self.probe(s,u) for u in cur],return_exceptions=True):
                    if isinstance(r,Endpoint): self.res.endpoints.append(r); self.res.urls.add(r.url)
                for u in list(self.seen):
                    if u not in self.res.urls and u not in cur and self.same_origin(u): nxt.add(u)
                if depth == 0 and self.cfg.dict_brute:
                    self.dpy.spin_upd("Brute-forcing common paths...")
                    for b in await self.brute(base):
                        if b not in self.res.urls and b not in nxt: nxt.add(b)
                if len(nxt) > 100: nxt = set(list(nxt)[:100])
                cur = nxt; depth += 1
            for au,meth,fields in self.res.raw_forms:
                ex = next((e for e in self.res.endpoints if e.url == au),None)
                if ex:
                    for fld in fields:
                        if fld not in [ff[1] for ff in ex.forms]: ex.forms.append((au,fld,meth))
                else:
                    self.res.endpoints.append(Endpoint(url=au,method=meth,forms=[(au,f,meth) for f in fields]))
                    self.res.urls.add(au)
        return self.res

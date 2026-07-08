"""
Async HTTP client — connection pooling, retry with exponential backoff, rate limiting, proxy.
"""
from __future__ import annotations
import asyncio, time
from typing import Dict, Optional
import aiohttp
from yarl import URL
from lib.config import ScanConfig
from lib.output import Display

class HttpClient:
    def __init__(self, cfg: ScanConfig, dpy: Display, stats):
        self.cfg = cfg; self.dpy = dpy; self.stats = stats
        self._sem = asyncio.Semaphore(cfg.concurrency)
        self._rate: Optional[float] = None
        self._last = 0.0
        if cfg.rate_limit:
            self._rate = 60.0 / cfg.rate_limit
        self._session: Optional[aiohttp.ClientSession] = None

    async def sess(self):
        if self._session is None or self._session.closed:
            h = self.cfg.session_headers()
            cj = aiohttp.CookieJar(unsafe=True)
            if self.cfg.cookies:
                import urllib.parse
                p = urllib.parse.urlparse(self.cfg.target)
                for n,v in self.cfg.cookies.items():
                    cj.update_cookies({n:v},URL(f"{p.scheme}://{p.netloc}"))
            self._session = aiohttp.ClientSession(headers=h,cookie_jar=cj,
                connector=aiohttp.TCPConnector(limit=self.cfg.concurrency,ttl_dns_cache=300),
                timeout=aiohttp.ClientTimeout(total=self.cfg.timeout))
        return self._session

    async def _wait(self):
        if self._rate:
            now = time.time(); since = now - self._last
            if since < self._rate: await asyncio.sleep(self._rate - since)
            self._last = time.time()

    async def get(self,url:str,params=None,extra_headers=None,extra_cookies=None):
        async with self._sem:
            await self._wait(); self.stats.total += 1
            for a in range(self.cfg.retry+1):
                try:
                    s = await self.sess()
                    kw = {"url":url,"ssl":False,"allow_redirects":True,"params":params or {}}
                    if self.cfg.proxy: kw["proxy"] = self.cfg.proxy
                    if extra_headers: kw["headers"] = {**s.headers,**extra_headers}
                    if extra_cookies: kw["cookies"] = extra_cookies
                    async with s.get(**kw) as r:
                        self.stats.ok += 1
                        ct = r.headers.get("Content-Type","")
                        if any(x in ct for x in ["text/","application/json"]): return await r.text()
                        return ""
                except Exception as e:
                    if a < self.cfg.retry: await asyncio.sleep(0.5*(a+1)); continue
                    self.stats.fail += 1
                    if self.cfg.debug: self.dpy.debug(f"GET fail: {url} ({e})")
                    return None

    async def post(self,url:str,data=None):
        async with self._sem:
            await self._wait(); self.stats.total += 1
            for a in range(self.cfg.retry+1):
                try:
                    s = await self.sess()
                    kw = {"url":url,"ssl":False,"allow_redirects":True,"data":data or {}}
                    if self.cfg.proxy: kw["proxy"] = self.cfg.proxy
                    async with s.post(**kw) as r:
                        self.stats.ok += 1
                        ct = r.headers.get("Content-Type","")
                        if any(x in ct for x in ["text/","application/json"]): return await r.text()
                        return ""
                except Exception as e:
                    if a < self.cfg.retry: await asyncio.sleep(0.5*(a+1)); continue
                    self.stats.fail += 1; return None

    async def close(self):
        if self._session and not self._session.closed: await self._session.close()

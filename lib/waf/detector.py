"""
WAF fingerprinting engine — detects 17+ WAFs using malicious probes and response analysis.
"""
from __future__ import annotations
import asyncio, urllib.parse
from typing import Dict, Optional
import aiohttp
from lib.config import ScanConfig
from lib.output import Display

SIGNATURES: Dict[str,list] = {
    "Cloudflare":       ["cloudflare","__cfduid","cf-ray","cf-cache-status"],
    "AWS WAF":          ["awswaf","awsalb","x-amz-rid"],
    "ModSecurity":      ["mod_security","modsecurity","owasp","modsec"],
    "Imperva/Incapsula":["incapsula","_incap_","visid_incap_"],
    "F5 BIG-IP ASM":    ["bigip","big-ip","TS","F5"],
    "Akamai":           ["akamai","ak_bmsc","akamai-x"],
    "Barracuda":        ["barracuda","barra"],
    "Sucuri":           ["sucuri","cloudproxy"],
    "Wordfence":        ["wordfence","wf_"],
    "Citrix NetScaler": ["ns_af","citrix"],
    "Palo Alto":        ["PAN-","pan_"],
    "Comodo":           ["comodo","cwatch"],
    "Fortinet/FortiWeb":["forti","fortigate","FORTIWAF"],
    "Radware":          ["radware","appwall"],
    "DenyAll":          ["denyall","sessiontest"],
    "Airlock":          ["airlock"],
    "Safe3":            ["safe3","urlscan"],
}

PROBES = [
    "<script>alert(1)</script>",
    "' OR '1'='1",
    "../../../etc/passwd",
    "{{7*7}}",
    "${7*7}",
    "<%--%>",
    "/*!*/",
]

class WAFDetector:
    def __init__(self, cfg: ScanConfig, dpy: Display):
        self.cfg = cfg; self.dpy = dpy

    async def detect(self) -> Optional[str]:
        target = self.cfg.target.rstrip("/")
        headers = self.cfg.session_headers()
        scores: Dict[str,int] = {}
        async with aiohttp.ClientSession(headers=headers,
            timeout=aiohttp.ClientTimeout(total=10)) as s:
            try:
                async with s.get(target,ssl=False) as r:
                    base_status = r.status
                    base_headers = dict(r.headers)
            except:
                base_status = 200; base_headers = {}
            for payload in PROBES:
                try:
                    qs = urllib.parse.urlencode({"q":payload})
                    async with s.get(f"{target}?{qs}",ssl=False) as r:
                        if r.status in (403,406,429,503,494,495,400) and r.status != base_status:
                            scores["_blocked"] = scores.get("_blocked",0)+1
                        hl = str(r.headers).lower()
                        for name,sigs in SIGNATURES.items():
                            for sig in sigs:
                                if sig.lower() in hl:
                                    scores[name] = scores.get(name,0)+1
                except:
                    pass
        if not scores: return None
        waf = {k:v for k,v in scores.items() if k != "_blocked"}
        if waf:
            best = max(waf,key=waf.get)
            if waf[best] >= 2: return best
        if scores.get("_blocked",0) >= 2: return "Unknown WAF (blocking detected)"
        return None

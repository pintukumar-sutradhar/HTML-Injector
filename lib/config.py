"""
Central configuration — dataclass with all scan parameters, auth, scope, rate limiting.
"""
from __future__ import annotations
import json, os, re, random
from dataclasses import dataclass, field
from typing import Dict, List, Optional

UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
]

@dataclass
class ScanConfig:
    target: str = ""
    timeout: int = 30
    delay: float = 0.0
    concurrency: int = 15
    max_depth: int = 3
    max_pages: int = 300
    proxy: Optional[str] = None
    retry: int = 2
    rate_limit: Optional[int] = None
    cookies: Dict[str,str] = field(default_factory=dict)
    bearer_token: Optional[str] = None
    auth_header: Optional[str] = None
    custom_headers: Dict[str,str] = field(default_factory=dict)
    user_agent: Optional[str] = None
    include_patterns: List[str] = field(default_factory=list)
    exclude_patterns: List[str] = field(default_factory=list)
    dict_brute: bool = False
    waf_fingerprint: bool = False
    attack_headers: bool = False
    attack_cookies: bool = False
    smart_fuzz: bool = False
    payload_min_confidence: Optional[str] = None
    payload_max_count: Optional[int] = None
    payload_categories: Optional[List[str]] = None
    output_file: Optional[str] = None
    save_db: bool = False
    db_name: Optional[str] = None
    verbose: bool = False
    debug: bool = False
    no_color: bool = False
    _include_re: Optional[re.Pattern] = field(default=None, repr=False)
    _exclude_re: Optional[re.Pattern] = field(default=None, repr=False)

    def __post_init__(self):
        if self.include_patterns:
            self._include_re = re.compile("|".join(f"({p})" for p in self.include_patterns), re.I)
        if self.exclude_patterns:
            self._exclude_re = re.compile("|".join(f"({p})" for p in self.exclude_patterns), re.I)
        if not self.user_agent:
            self.user_agent = random.choice(UAS)

    def in_scope(self, url: str) -> bool:
        if self._include_re and not self._exclude_re:
            return bool(self._include_re.search(url))
        if self._exclude_re and self._exclude_re.search(url):
            return False
        if self._include_re:
            return bool(self._include_re.search(url))
        return True

    def session_headers(self) -> Dict[str,str]:
        h = dict(self.custom_headers)
        h.setdefault("User-Agent", self.user_agent or UAS[0])
        if self.bearer_token:
            h["Authorization"] = f"Bearer {self.bearer_token}"
        elif self.auth_header:
            h["Authorization"] = self.auth_header
        return h


def parse_cookie_string(s: str) -> Dict[str,str]:
    d = {}
    for pair in s.split(";"):
        pair = pair.strip()
        if "=" in pair:
            k, _, v = pair.partition("=")
            d[k.strip()] = v.strip()
    return d

def load_cookie_file(path: str) -> Dict[str,str]:
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    cookies = {}
    try:
        with open(path) as f:
            data = json.load(f)
        if isinstance(data, list):
            for e in data:
                n = e.get("name","")
                if n:
                    cookies[n] = e.get("value","")
        elif isinstance(data, dict):
            cookies.update(data)
        return cookies
    except (json.JSONDecodeError, TypeError):
        pass
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("HttpOnly"):
                continue
            parts = line.split("\t")
            if len(parts) >= 7:
                n = parts[5].strip()
                if n:
                    cookies[n] = parts[6].strip()
    return cookies

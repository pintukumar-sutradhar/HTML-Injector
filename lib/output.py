"""
Animated display engine — spinner, deep findings with impact, summary, multi-format reports.
"""
from __future__ import annotations
import csv, itertools, json, os, sys, threading, time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from collections import Counter
from lib.config import ScanConfig

class C:
    R="\033[0m"; B="\033[1m"; D="\033[2m"; RED="\033[91m"; GRN="\033[92m"
    YEL="\033[93m"; BLU="\033[94m"; MAG="\033[95m"; CYN="\033[96m"; WHT="\033[97m"
    GRY="\033[90m"; ORN="\033[38;5;214m"; LR="\033[91m"; LG="\033[92m"; LC="\033[96m"

def col(t, c, b=False):
    return f"{C.B}{c}{t}{C.R}" if b else f"{c}{t}{C.R}"

IMPACT_MAP = {
    "HTML Injection": "Content injection, phishing, defacement",
    "Attribute Injection": "Event handler execution, XSS via attributes",
    "JavaScript Injection": "Full XSS — session theft, keylogging, data exfiltration",
    "CSS Injection": "Data exfiltration via CSS selectors, clickjacking",
    "Template": "Server-side template injection, SSTI",
    "SVG": "SVG-based XSS, content injection, phishing",
    "MathML": "MathML-based XSS",
    "Data URI": "Protocol handler XSS, content injection",
    "Polyglot": "Multi-vector WAF bypass, universal XSS",
    "WAF Bypass": "Security filter / WAF evasion",
    "Encoded": "Input validation bypass via encoding tricks",
    "Form Injection": "Form-based XSS, CSRF token leakage",
    "Meta": "Meta tag injection, redirect XSS",
    "Embed/Object": "Embedded object XSS, plugin abuse",
    "XML": "XXE, XML injection, information disclosure",
    "SSI": "Server-side include injection, RCE",
    "Protocol": "Protocol handler XSS (javascript:, vbscript:)",
    "Unicode": "Unicode normalization bypass",
    "Null Byte": "Null byte injection, filter bypass",
    "XSS": "Cross-site scripting — cookie theft, page defacement",
}

@dataclass
class Finding:
    payload_id: str = ""
    payload_name: str = ""
    payload: str = ""
    injection_type: str = ""
    confidence: str = ""
    impact: str = ""
    evidence: str = ""
    url: str = ""
    method: str = ""
    parameter: str = ""
    response_snippet: str = ""
    timestamp: float = 0.0

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = time.time()
        if not self.impact:
            self.impact = IMPACT_MAP.get(self.injection_type, "Unknown")

    def to_dict(self):
        return {
            "payload_id": self.payload_id,
            "payload_name": self.payload_name,
            "payload": self.payload,
            "injection_type": self.injection_type,
            "confidence": self.confidence,
            "impact": self.impact,
            "url": self.url,
            "method": self.method,
            "parameter": self.parameter,
            "evidence": self.evidence[:300],
        }


class Spinner:
    def __init__(self):
        self._chars = itertools.cycle(["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"])
        self._text = ""
        self._running = False
        self._t = None
        self._lock = threading.Lock()

    def start(self, text):
        self._text = text
        self._running = True
        self._t = threading.Thread(target=self._spin, daemon=True)
        self._t.start()

    def _spin(self):
        while self._running:
            with self._lock:
                sys.stdout.write(f"\r  {col(next(self._chars), C.CYN)} {self._text}  ")
                sys.stdout.flush()
            time.sleep(0.08)

    def update(self, text):
        with self._lock:
            self._text = text

    def stop(self, msg=""):
        self._running = False
        if self._t:
            self._t.join(0.3)
        sys.stdout.write("\r" + " " * 90 + "\r")
        sys.stdout.flush()
        if msg:
            print(f"  {col('✓', C.GRN, True)} {col(msg, C.GRN)}")

    def cleanup(self):
        self._running = False
        if self._t:
            self._t.join(0.3)
        sys.stdout.write("\r" + " " * 90 + "\r")
        sys.stdout.flush()


class Display:
    def __init__(self, cfg: ScanConfig):
        self.cfg = cfg
        self.sp = Spinner()
        self.findings: List[Finding] = []
        self._seen: set = set()
        self._c = not cfg.no_color

    def info(self, msg):
        print(f"  {col('▸', C.BLU) if self._c else '[*]'} {msg}")

    def ok(self, msg):
        p = col('✓', C.GRN, True) if self._c else '[+]'
        v = col(msg, C.GRN) if self._c else msg
        print(f"  {p} {v}")

    def warn(self, msg):
        p = col('!', C.YEL) if self._c else '[!]'
        v = col(msg, C.YEL) if self._c else msg
        print(f"  {p} {v}")

    def err(self, msg):
        p = col('✗', C.RED, True) if self._c else '[-]'
        v = col(msg, C.RED) if self._c else msg
        print(f"  {p} {v}", file=sys.stderr)

    def verbose(self, msg):
        if self.cfg.verbose:
            p = col('·', C.GRY) if self._c else '[.]'
            v = col(msg, C.GRY) if self._c else msg
            print(f"  {p} {v}")

    def debug(self, msg):
        if self.cfg.debug:
            p = col('⚙', C.MAG) if self._c else '[DEBUG]'
            v = col(msg, C.MAG) if self._c else msg
            print(f"  {p} {v}")

    def spin(self, t):
        self.sp.start(t)

    def spin_upd(self, t):
        self.sp.update(t)

    def spin_stop(self, m=""):
        self.sp.stop(m)

    def spin_clean(self):
        self.sp.cleanup()

    def banner(self, target, cfg):
        if self._c:
            print(f"""
{col('  ╔════════════════════════════════════════════════════════════╗', C.CYN, True)}
{col('  ║', C.CYN, True)}           {col('H T M L - I n j e c t o r', C.RED, True)}             {col('║', C.CYN, True)}
{col('  ║', C.CYN, True)}     {col('Automated Injection Security Scanner', C.CYN)}      {col('║', C.CYN, True)}
{col('  ╚════════════════════════════════════════════════════════════╝', C.CYN, True)}""")
        else:
            print("HTML-Injector v2.0\n" + "=" * 50)
        self.info(f"Target: {col(target, C.WHT, True) if self._c else target}")
        if cfg.cookies:
            self.info(f"Auth: {col('Cookies loaded', C.GRN) if self._c else 'Cookies loaded'}")
        if cfg.bearer_token:
            self.info(f"Auth: {col('Bearer token', C.GRN) if self._c else 'Bearer token'}")

    def section(self, title, sub=""):
        if self._c:
            print(f"\n{col(f'  ┌─ {title}', C.CYN, True)}")
            if sub:
                print(col(f'  ├ {sub}', C.GRY))
            print(col(f'  └{"─" * 55}', C.CYN))
        else:
            print(f"\n  --- {title} ---")
            if sub:
                print(f"  {sub}")

    def add_finding(self, f: Finding) -> bool:
        fk = f"{f.url}|{f.parameter}|{f.payload_id}"
        if fk in self._seen:
            return False
        self._seen.add(fk)
        self.findings.append(f)
        cm = {"Low": C.YEL, "Medium": C.ORN, "High": C.LR, "Confirmed": C.RED}
        cc = cm.get(f.confidence, C.RED)
        if self._c:
            print(f"""
  {col('✦', C.RED, True)} {col(f'VULNERABILITY: {f.payload_name}', C.RED, True)}
    {col('Target:', C.GRY):12} {col(f.url, C.WHT)}
    {col('Method:', C.GRY):12} {col(f.method, C.CYN)}
    {col('Parameter:', C.GRY):12} {col(f.parameter, C.YEL)}
    {col('Type:', C.GRY):12} {col(f.injection_type, C.MAG)}
    {col('Payload:', C.GRY):12} {col(f.payload[:90], C.LC)}
    {col('Confidence:', C.GRY):12} {col(f.confidence, cc, True)}
    {col('Impact:', C.GRY):12} {col(f.impact, C.RED if f.confidence in ('High','Confirmed') else C.YEL)}
    {col('Evidence:', C.GRY):12} {col(f.evidence[:150], C.WHT, True)}""")
        else:
            print(f"\n  VULNERABILITY: {f.payload_name}")
            print(f"    URL: {f.url}")
            print(f"    Method: {f.method}")
            print(f"    Param: {f.parameter}")
            print(f"    Type: {f.injection_type}")
            print(f"    Payload: {f.payload[:90]}")
            print(f"    Confidence: {f.confidence}")
            print(f"    Impact: {f.impact}")
            print(f"    Evidence: {f.evidence[:150]}")
        return True

    def print_summary(self, stats):
        nf = len(self.findings)
        el = stats.elapsed
        if self._c:
            border = "═" * 55
            print(f"\n{col(f'  ╔═{border}═╗', C.GRN, True)}")
            print(col(f'  ║  SCAN COMPLETE{" " * 44}║', C.GRN, True))
            print(col(f'  ╚═{border}═╝', C.GRN, True))
            print(f"\n  {col('📊 Statistics', C.CYN, True)}")
            print(f"  {'─' * 42}")
            self._stat("Crawled URLs", f"{stats.crawled}")
            self._stat("Endpoints Tested", f"{stats.tested}")
            self._stat("Total Requests", f"{stats.total}")
            self._stat("Successful", f"{stats.ok}", C.GRN)
            fcol = C.RED if stats.fail > 0 else C.GRY
            self._stat("Failed", f"{stats.fail}", fcol)
            fcol2 = C.RED if nf > 0 else C.GRN
            self._stat("Findings", f"{nf}", fcol2, True)
            self._stat("Time", f"{el:.2f}s")
            self._stat("Speed", f"{stats.rps:.1f} req/s")
        else:
            print(f"\nSCAN COMPLETE")
            print(f"Crawled:{stats.crawled} Tested:{stats.tested} Req:{stats.total} Findings:{nf} Time:{el:.2f}s")

        if nf > 0:
            cc = Counter(f.confidence for f in self.findings)
            tc = Counter(f.injection_type for f in self.findings)
            ic = Counter(f.impact[:60] for f in self.findings)
            if self._c:
                print(f"\n  {col('📋 By Confidence', C.CYN, True)}")
                print(f"  {'─' * 42}")
                for k, v in sorted(cc.items()):
                    ck = {"Low": C.YEL, "Medium": C.ORN, "High": C.LR, "Confirmed": C.RED}.get(k, C.WHT)
                    print(f"    {col(k, ck, True)}: {col(str(v), C.WHT)}")
                print(f"\n  {col('🔬 By Injection Type', C.CYN, True)}")
                print(f"  {'─' * 42}")
                for k, v in sorted(tc.items()):
                    print(f"    {col(k, C.MAG)}: {col(str(v), C.WHT)}")
                print(f"\n  {col('⚠  Impact Summary', C.CYN, True)}")
                print(f"  {'─' * 42}")
                for k, v in sorted(ic.items(), key=lambda x: -x[1]):
                    impcol = C.RED if 'XSS' in k or 'session' in k or 'theft' in k or 'RCE' in k else C.YEL
                    print(f"    {col(k[:60], impcol)}: {col(str(v), C.WHT)}")
            else:
                print(f"\nConfidence:" + "".join(f"\n  {k}:{v}" for k, v in sorted(cc.items())))
                print(f"\nType:" + "".join(f"\n  {k}:{v}" for k, v in sorted(tc.items())))
        else:
            m = col('✅ No vulnerabilities found', C.GRN, True) if self._c else '\n  [+] No vulnerabilities found'
            print(f"\n  {m}")
        print()

    def _stat(self, l, v, vc=C.WHT, vb=False):
        if self._c:
            print(f"    {col(l + ':', C.GRY):24} {col(v, vc, vb)}")
        else:
            print(f"    {l}: {v}")

    def endpoint_report(self, url, findings):
        if not findings:
            return
        if self._c:
            print(f"\n  {col('📄 Endpoint:', C.CYN, True)} {col(url, C.WHT)}")
            print(f"  {'─' * 60}")
            for f in findings:
                ck = {"Low": C.YEL, "Medium": C.ORN, "High": C.LR, "Confirmed": C.RED}.get(f.confidence, C.WHT)
                imp = f.impact[:40]
                impcol = C.RED if 'XSS' in imp or 'session' in imp or 'RCE' in imp else C.YEL
                print(f"    {col(f.parameter + ':', C.GRY):20} {col(f.payload_name, C.CYN):35} {col(f.confidence, ck, True):12} {col(imp, impcol)}")
        else:
            print(f"\nEndpoint: {url}")
            for f in findings:
                print(f"  {f.parameter}: {f.payload_name} [{f.confidence}] - {f.impact[:40]}")

    def write_output(self, stats, cfg):
        fp = cfg.output_file
        if not fp:
            return
        ext = os.path.splitext(fp)[1].lower()
        fmt = {".json": "json", ".html": "html", ".htm": "html", ".md": "md", ".csv": "csv"}.get(ext, "json")
        if fmt == "json":
            self._write_json(fp, stats, cfg)
        elif fmt == "html":
            self._write_html(fp, stats, cfg)
        elif fmt == "md":
            self._write_md(fp, stats, cfg)
        elif fmt == "csv":
            self._write_csv(fp, stats)

    def _write_json(self, fp, stats, cfg):
        data = {
            "tool": "HTML-Injector", "version": "2.0.0",
            "scan_date": datetime.now(timezone.utc).isoformat(),
            "target": cfg.target,
            "statistics": {
                "crawled": stats.crawled, "tested": stats.tested,
                "requests": stats.total, "successful": stats.ok,
                "failed": stats.fail, "findings": len(self.findings),
                "elapsed_seconds": round(stats.elapsed, 2),
            },
            "findings": [f.to_dict() for f in self.findings],
        }
        with open(fp, "w") as f:
            json.dump(data, f, indent=2)
        self.ok(f"Results -> {fp}")

    def _write_html(self, fp, stats, cfg):
        rows = ""
        for f in self.findings:
            rows += f"""<tr>
            <td>{f.payload_id}</td>
            <td class="{f.confidence}">{f.confidence}</td>
            <td>{f.url[:80]}</td>
            <td>{f.method}</td>
            <td>{f.parameter}</td>
            <td>{f.injection_type}</td>
            <td>{f.impact[:60]}</td>
            <td><code>{f.payload[:60]}</code></td>
            <td><code>{f.evidence[:80]}</code></td>
        </tr>"""
        html = f"""<!DOCTYPE html>
<html><head>
<meta charset="utf-8">
<title>HTML-Injector Security Report</title>
<style>
*{{box-sizing:border-box}}
body{{font-family:-apple-system,system-ui,sans-serif;max-width:1500px;margin:2em auto;padding:0 1em;background:#fafafa;color:#333}}
h1{{color:#d32f2f;border-bottom:3px solid #d32f2f;padding-bottom:.3em}}
h2{{color:#333;margin-top:2em}}
.stats{{display:flex;gap:1em;flex-wrap:wrap;margin:1.5em 0}}
.stat{{background:#fff;border:1px solid #e0e0e0;border-radius:10px;padding:1em 1.8em;box-shadow:0 2px 4px rgba(0,0,0,.06)}}
.sv{{font-size:1.8em;font-weight:700;color:#d32f2f}}
.sl{{font-size:.85em;color:#666;margin-top:.3em}}
table{{border-collapse:collapse;width:100%;background:#fff;box-shadow:0 2px 8px rgba(0,0,0,.08);border-radius:8px;overflow:hidden}}
th{{background:#d32f2f;color:#fff;padding:14px 10px;text-align:left;text-transform:uppercase;font-size:.8em;letter-spacing:.5px}}
td{{border-bottom:1px solid #eee;padding:12px 10px;font-size:.85em}}
tr:hover{{background:#f5f5f5}}
tr:last-child td{{border-bottom:none}}
code{{background:#f5f5f5;padding:2px 6px;border-radius:3px;font-family:monospace;font-size:.9em}}
.Confirmed{{color:#d32f2f;font-weight:700}} .High{{color:#e65100;font-weight:700}}
.Medium{{color:#f9a825}} .Low{{color:#757575}}
.summary-grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:1em;margin:1em 0}}
.summary-card{{background:#fff;border:1px solid #e0e0e0;border-radius:8px;padding:1em}}
.summary-card h3{{margin:0 0 .5em 0;font-size:.9em;color:#666;text-transform:uppercase}}
.summary-card .count{{font-size:1.4em;font-weight:700}}
</style></head><body>
<h1>HTML-Injector — Security Assessment Report</h1>
<p><strong>Target:</strong> <a href="{cfg.target}">{cfg.target}</a> | <strong>Date:</strong> {datetime.now().isoformat()}</p>
<div class="stats">
<div class="stat"><div class="sv">{stats.crawled}</div><div class="sl">URLs Crawled</div></div>
<div class="stat"><div class="sv">{stats.tested}</div><div class="sl">Endpoints Tested</div></div>
<div class="stat"><div class="sv">{len(self.findings)}</div><div class="sl">Vulnerabilities Found</div></div>
<div class="stat"><div class="sv">{stats.total}</div><div class="sl">HTTP Requests</div></div>
<div class="stat"><div class="sv">{stats.elapsed:.1f}s</div><div class="sl">Scan Duration</div></div>
</div>
<h2>Executive Summary</h2>
<div class="summary-grid">
<div class="summary-card"><h3>Confirmed</h3><div class="count" style="color:#d32f2f">{sum(1 for f in self.findings if f.confidence=='Confirmed')}</div></div>
<div class="summary-card"><h3>High</h3><div class="count" style="color:#e65100">{sum(1 for f in self.findings if f.confidence=='High')}</div></div>
<div class="summary-card"><h3>Medium</h3><div class="count" style="color:#f9a825">{sum(1 for f in self.findings if f.confidence=='Medium')}</div></div>
<div class="summary-card"><h3>Low</h3><div class="count" style="color:#757575">{sum(1 for f in self.findings if f.confidence=='Low')}</div></div>
</div>
<h2>Vulnerability Details ({len(self.findings)})</h2>
<table><thead><tr>
<th>ID</th><th>Severity</th><th>URL</th><th>Method</th><th>Param</th><th>Type</th><th>Impact</th><th>Payload</th><th>Evidence</th>
</tr></thead><tbody>{rows}</tbody></table>
</body></html>"""
        with open(fp, "w") as f:
            f.write(html)
        self.ok(f"HTML Report -> {fp}")

    def _write_md(self, fp, stats, cfg):
        rows = "\n".join(
            f"| {f.payload_id} | {f.confidence} | {f.url} | {f.method} | {f.parameter} | {f.injection_type} | {f.impact[:40]} | {f.payload[:40]} |"
            for f in self.findings)
        with open(fp, "w") as f:
            f.write(
                f"# HTML-Injector Security Report\n\n"
                f"**Target:** {cfg.target} | **Date:** {datetime.now().isoformat()}\n\n"
                f"## Statistics\n"
                f"- Crawled: {stats.crawled}\n"
                f"- Tested: {stats.tested}\n"
                f"- Findings: {len(self.findings)}\n"
                f"- Requests: {stats.total}\n"
                f"- Duration: {stats.elapsed:.2f}s\n\n"
                f"## Findings ({len(self.findings)})\n"
                f"| ID | Severity | URL | Method | Param | Type | Impact | Payload |\n"
                f"|---|---|---|---|---|---|---|---|\n{rows}\n")
        self.ok(f"Markdown Report -> {fp}")

    def _write_csv(self, fp, stats):
        with open(fp, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["ID", "Confidence", "URL", "Method", "Parameter", "Type", "Impact", "Payload", "Evidence"])
            for ff in self.findings:
                w.writerow([
                    ff.payload_id, ff.confidence, ff.url, ff.method,
                    ff.parameter, ff.injection_type, ff.impact,
                    ff.payload, ff.evidence[:200],
                ])
        self.ok(f"CSV Report -> {fp}")

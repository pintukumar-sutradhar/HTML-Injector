"""
Advanced reporting engine — generates professional reports in multiple formats.
"""
from __future__ import annotations
import csv, json, os
from datetime import datetime
from typing import Dict, List
from collections import Counter
from lib.output import Finding, Display
from lib.config import ScanConfig

class ReportEngine:
    def __init__(self, cfg: ScanConfig, dpy: Display):
        self.cfg = cfg; self.dpy = dpy

    def generate(self, findings: List[Finding], stats, output_path: str, fmt: str = "auto"):
        if fmt == "auto":
            ext = os.path.splitext(output_path)[1].lower()
            fmt = {".json":"json",".html":"html",".md":"md",".csv":"csv"}.get(ext,"json")
        if fmt == "json": self._json(findings, stats, output_path)
        elif fmt == "html": self._html(findings, stats, output_path)
        elif fmt == "md": self._md(findings, stats, output_path)
        elif fmt == "csv": self._csv(findings, output_path)

    def _json(self, findings, stats, path):
        data = {
            "tool": "HTML-Injector", "version": "2.0.0",
            "scan_date": datetime.utcnow().isoformat(),
            "target": self.cfg.target,
            "statistics": {
                "crawled": stats.crawled, "tested": stats.tested,
                "requests": stats.total, "successful": stats.ok,
                "failed": stats.fail, "findings": len(findings),
                "elapsed_seconds": round(stats.elapsed, 2),
            },
            "findings": [f.to_dict() for f in findings],
        }
        with open(path, "w") as f: json.dump(data, f, indent=2)
        self.dpy.ok(f"JSON Report -> {path}")

    def _html(self, findings, stats, path):
        rows = ""
        for f in findings:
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
        cc = Counter(f.confidence for f in findings)
        h = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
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
        tr:hover{{background:#f5f5f5}} tr:last-child td{{border-bottom:none}}
        code{{background:#f5f5f5;padding:2px 6px;border-radius:3px;font-family:monospace;font-size:.9em}}
        .Confirmed{{color:#d32f2f;font-weight:700}} .High{{color:#e65100;font-weight:700}}
        .Medium{{color:#f9a825}} .Low{{color:#757575}}
        .summary-grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:1em;margin:1em 0}}
        .summary-card{{background:#fff;border:1px solid #e0e0e0;border-radius:8px;padding:1em}}
        .summary-card h3{{margin:0 0 .5em 0;font-size:.9em;color:#666;text-transform:uppercase}}
        .summary-card .count{{font-size:1.4em;font-weight:700}}
        </style></head><body>
        <h1>HTML-Injector — Security Assessment Report</h1>
        <p><strong>Target:</strong> <a href="{self.cfg.target}">{self.cfg.target}</a> | <strong>Date:</strong> {datetime.now().isoformat()}</p>
        <div class="stats">
        <div class="stat"><div class="sv">{stats.crawled}</div><div class="sl">URLs Crawled</div></div>
        <div class="stat"><div class="sv">{stats.tested}</div><div class="sl">Endpoints Tested</div></div>
        <div class="stat"><div class="sv">{len(findings)}</div><div class="sl">Vulnerabilities Found</div></div>
        <div class="stat"><div class="sv">{stats.total}</div><div class="sl">HTTP Requests</div></div>
        <div class="stat"><div class="sv">{stats.elapsed:.1f}s</div><div class="sl">Scan Duration</div></div>
        </div>
        <h2>Executive Summary</h2>
        <div class="summary-grid">
        <div class="summary-card"><h3>Confirmed</h3><div class="count" style="color:#d32f2f">{cc.get("Confirmed",0)}</div></div>
        <div class="summary-card"><h3>High</h3><div class="count" style="color:#e65100">{cc.get("High",0)}</div></div>
        <div class="summary-card"><h3>Medium</h3><div class="count" style="color:#f9a825">{cc.get("Medium",0)}</div></div>
        <div class="summary-card"><h3>Low</h3><div class="count" style="color:#757575">{cc.get("Low",0)}</div></div>
        </div>
        <h2>Vulnerability Details ({len(findings)})</h2>
        <table><thead><tr>
        <th>ID</th><th>Severity</th><th>URL</th><th>Method</th><th>Param</th><th>Type</th><th>Impact</th><th>Payload</th><th>Evidence</th>
        </tr></thead><tbody>{rows}</tbody></table>
        </body></html>"""
        with open(path, "w") as f: f.write(h)
        self.dpy.ok(f"HTML Report -> {path}")

    def _md(self, findings, stats, path):
        rows = "\n".join(
            f"| {f.payload_id} | {f.confidence} | {f.url} | {f.method} | {f.parameter} | {f.injection_type} | {f.impact[:40]} | {f.payload[:40]} |"
            for f in findings)
        with open(path, "w") as f:
            f.write(f"# HTML-Injector Security Report\n\n"
                    f"**Target:** {self.cfg.target} | **Date:** {datetime.now().isoformat()}\n\n"
                    f"## Statistics\n"
                    f"- Crawled: {stats.crawled}\n- Tested: {stats.tested}\n"
                    f"- Findings: {len(findings)}\n- Requests: {stats.total}\n"
                    f"- Duration: {stats.elapsed:.2f}s\n\n"
                    f"## Findings ({len(findings)})\n"
                    f"| ID | Severity | URL | Method | Param | Type | Impact | Payload |\n"
                    f"|---|---|---|---|---|---|---|---|\n{rows}\n")
        self.dpy.ok(f"Markdown Report -> {path}")

    def _csv(self, findings, path):
        with open(path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["ID","Confidence","URL","Method","Parameter","Type","Impact","Payload","Evidence"])
            for ff in findings:
                w.writerow([ff.payload_id,ff.confidence,ff.url,ff.method,ff.parameter,
                          ff.injection_type,ff.impact,ff.payload,ff.evidence[:200]])
        self.dpy.ok(f"CSV Report -> {path}")

"""
Payload base classes, enums, and impact mappings.
"""
from __future__ import annotations
from enum import Enum
from dataclasses import dataclass
from typing import Optional

class Confidence(Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CONFIRMED = "Confirmed"
    def __str__(self):
        return self.value

class InjType(Enum):
    HTML = "HTML Injection"
    ATTR = "Attribute Injection"
    JS = "JavaScript Injection"
    CSS = "CSS Injection"
    TEMPLATE = "Template"
    SVG = "SVG"
    MATHML = "MathML"
    DATA = "Data URI"
    POLYGLOT = "Polyglot"
    WAF = "WAF Bypass"
    ENCODED = "Encoded"
    FORM = "Form Injection"
    META = "Meta"
    EMBED = "Embed/Object"
    XML = "XML"
    SSI = "SSI"
    PROTOCOL = "Protocol"
    UNICODE = "Unicode"
    NULLBYTE = "Null Byte"
    XSS = "XSS"
    def __str__(self):
        return self.value

IMPACTS = {
    InjType.HTML: "Content injection, phishing, defacement",
    InjType.ATTR: "Event handler execution, XSS via attributes",
    InjType.JS: "Full XSS — session theft, keylogging, data exfiltration",
    InjType.CSS: "Data exfiltration via CSS selectors, clickjacking",
    InjType.TEMPLATE: "Server-side template injection, SSTI",
    InjType.SVG: "SVG-based XSS, content injection, phishing",
    InjType.MATHML: "MathML-based XSS",
    InjType.DATA: "Protocol handler XSS, content injection",
    InjType.POLYGLOT: "Multi-vector WAF bypass, universal XSS",
    InjType.WAF: "Security filter / WAF evasion",
    InjType.ENCODED: "Input validation bypass via encoding tricks",
    InjType.FORM: "Form-based XSS, CSRF token leakage",
    InjType.META: "Meta tag injection, redirect XSS",
    InjType.EMBED: "Embedded object XSS, plugin abuse",
    InjType.XML: "XXE, XML injection, information disclosure",
    InjType.SSI: "Server-side include injection, RCE",
    InjType.PROTOCOL: "Protocol handler XSS (javascript:, vbscript:)",
    InjType.UNICODE: "Unicode normalization bypass",
    InjType.NULLBYTE: "Null byte injection, filter bypass",
    InjType.XSS: "Cross-site scripting — cookie theft, page defacement",
}

@dataclass
class Payload:
    id: str
    name: str
    payload: str
    inj_type: InjType
    confidence: Confidence
    evidence: Optional[str] = None
    category: str = "generic"
    impact: str = ""

    def __post_init__(self):
        if not self.impact:
            self.impact = IMPACTS.get(self.inj_type, "Unknown")

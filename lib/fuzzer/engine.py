"""
Smart fuzzer — context-aware payload mutation based on application response analysis.
"""
from __future__ import annotations
import random
from typing import Dict, List, Optional
from lib.payloads.base import Payload, InjType, Confidence

class SmartFuzzer:
    """Analyzes responses and generates context-aware mutations."""

    def __init__(self):
        self._cache: List[Payload] = []
        self._n = 0

    def _id(self):
        self._n += 1
        return f"F-{50000 + self._n:05d}"

    def mutate(self, payload: str, response: str) -> List[Payload]:
        """Generate mutations based on reflection characteristics in the response."""
        results = []
        if payload in response:
            # Tag wrapping mutation
            if "<script>" in payload:
                for tag in ["div","span","p","a","body","svg"]:
                    results.append(Payload(
                        id=self._id(), name=f"Fuzz wrap {tag}",
                        payload=f"<{tag}>{payload}</{tag}>",
                        inj_type=InjType.HTML, confidence=Confidence.MEDIUM, category="fuzz"))

            # Quote mutation
            if '"' in payload:
                results.append(Payload(
                    id=self._id(), name="Fuzz sq",
                    payload=payload.replace('"',"'"),
                    inj_type=InjType.ATTR, confidence=Confidence.MEDIUM, category="fuzz"))
                results.append(Payload(
                    id=self._id(), name="Fuzz nq",
                    payload=payload.replace('"',"").replace("'",""),
                    inj_type=InjType.ATTR, confidence=Confidence.MEDIUM, category="fuzz"))

            # Case mutation
            mc = "".join(c.upper() if random.random()>0.5 else c.lower() for c in payload)
            if mc != payload:
                results.append(Payload(
                    id=self._id(), name="Fuzz mixedcase",
                    payload=mc, inj_type=InjType.WAF, confidence=Confidence.LOW, category="fuzz"))

            # Space mutation
            for sep,sn in [("\t","tab"),("\n","nl"),("\r","cr"),("/**/","comm")]:
                if " " in payload:
                    results.append(Payload(
                        id=self._id(), name=f"Fuzz {sn}",
                        payload=payload.replace(" ",sep),
                        inj_type=InjType.WAF, confidence=Confidence.LOW, category="fuzz"))

            # Encoding mutation on first <
            if "<" in payload:
                for en,ch in [("hex","&#x3c;"),("dec","&#60;"),("named","&lt;")]:
                    mutated = payload.replace("<",ch,1)
                    if mutated != payload:
                        results.append(Payload(
                            id=self._id(), name=f"Fuzz {en}",
                            payload=mutated, inj_type=InjType.ENCODED,
                            confidence=Confidence.LOW, category="fuzz"))

        # Double-encoding if response shows HTML-encoded reflection
        if "&lt;" in response and "&gt;" in response and "&lt;" not in payload:
            results.append(Payload(
                id=self._id(), name="Fuzz doubleenc",
                payload=payload.replace("<","&lt;").replace(">","&gt;"),
                inj_type=InjType.ENCODED, confidence=Confidence.LOW, category="fuzz"))

        return results

    def mutate_all(self, payloads: List[Payload], response_map: Dict[str,str]) -> List[Payload]:
        """Apply mutations across all payloads that had reflection."""
        self._cache = []
        for p in payloads:
            resp = response_map.get(p.payload, "")
            if resp:
                self._cache.extend(self.mutate(p.payload, resp))
        return self._cache

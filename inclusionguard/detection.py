"""Evidence correlation and transparent confidence scoring for safe canary checks."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re


@dataclass(frozen=True)
class Evidence:
    source: str
    indicator: str
    response_hash: str
    baseline_differs: bool
    corroborated: bool = False


@dataclass(frozen=True)
class Detection:
    detected: bool
    severity: str
    confidence: int
    confidence_label: str
    rationale: tuple[str, ...]
    evidence: tuple[Evidence, ...]


class AdvancedDetectionEngine:
    """Correlates low-sensitivity indicators; never stores or returns response bodies."""
    MARKERS = ("localhost", "[fonts]", "for 16-bit app support")

    @staticmethod
    def _hash(body: bytes) -> str:
        return hashlib.sha256(body).hexdigest()

    def analyze(self, body: bytes, baseline: bytes = b"", content_type: str = "") -> Detection:
        if not body or body.strip() == baseline.strip():
            return Detection(False, "Info", 0, "None", ("Response is empty or identical to baseline.",), ())
        text = body.decode("utf-8", "replace")
        base = baseline.decode("utf-8", "replace").lower()
        found = [m for m in self.MARKERS if m in text.lower() and m not in base]
        evidence = tuple(Evidence("response", m, self._hash(body), True) for m in found)
        rationale = []
        if found:
            rationale.append("A known low-sensitivity canary indicator differs from the baseline.")
            score = min(100, 85 + 5 * (len(set(found)) - 1))
            label = "High" if score >= 80 else "Medium"
            return Detection(True, "High", score, label, tuple(rationale), evidence)
        ctype = content_type.lower()
        candidate = text.strip()
        if (ctype.startswith("text/plain") or "application/json" in ctype) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}", candidate or "") and candidate.lower() not in base:
            rationale.append("A hostname-shaped text response differs from baseline; this is heuristic evidence only.")
            return Detection(True, "Medium", 55, "Medium", tuple(rationale),
                             (Evidence("response-heuristic", "hostname-like canary content", self._hash(body), True),))
        return Detection(False, "Info", 0, "None", ("No supported canary indicator was found.",), ())

    def correlate(self, detections: list[Detection]) -> Detection:
        """Require two independently executed probes; identical evidence is valid corroboration."""
        valid = [item for item in detections if item.detected and item.evidence]
        evidence = tuple(item for detection in valid for item in detection.evidence)
        if not evidence:
            return Detection(False, "Info", 0, "None", ("No evidence to correlate.",), ())
        indicator_sets = [set(item.indicator for item in detection.evidence) for detection in valid]
        has_matching_indicator = any(indicator_sets[i] & indicator_sets[j] for i in range(len(indicator_sets)) for j in range(i + 1, len(indicator_sets)))
        if len(valid) >= 2 and has_matching_indicator and all(item.baseline_differs for item in evidence):
            return Detection(True, "High", 90, "High",
                             ("At least two independent probe executions produced matching canary evidence.",
                              "Each response differs from its own baseline; response bodies are not retained."),
                             tuple(Evidence(e.source, e.indicator, e.response_hash, e.baseline_differs, True) for e in evidence))
        best = max(valid, key=lambda item: item.confidence)
        return Detection(best.detected, best.severity, min(best.confidence, 65), "Medium",
                         best.rationale + ("Independent probe corroboration is insufficient; confidence was capped.",), evidence)

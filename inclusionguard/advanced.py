"""Conservative evidence analysis for authorized, non-destructive assessments."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass
from typing import Iterable


@dataclass(frozen=True)
class Evidence:
    indicator: str
    confidence: str
    response_fingerprint: str
    payload_variant: str
    status_code: int | None
    content_type: str


@dataclass(frozen=True)
class Correlation:
    confirmed: bool
    confidence_score: int
    confidence_label: str
    rationale: str
    evidence_count: int


class AdvancedDetectionEngine:
    """Classify only low-sensitivity indicators; never retain response bodies."""

    def inspect(self, body: bytes, baseline: bytes, content_type: str,
                payload_variant: str, status_code: int | None) -> Evidence | None:
        from .autoscan import AutoScanner
        signal = AutoScanner._response_indicator(body, baseline, content_type)
        if signal is None or status_code is None or not 200 <= status_code < 300:
            return None
        indicator, confidence = signal
        return Evidence(
            indicator=indicator,
            confidence=confidence,
            response_fingerprint=hashlib.sha256(body.strip()).hexdigest(),
            payload_variant=str(payload_variant),
            status_code=status_code,
            content_type=(content_type or "")[:120],
        )


def correlate_evidence(items: Iterable[Evidence]) -> Correlation:
    evidence = list(items)
    for index, first in enumerate(evidence):
        for second in evidence[index + 1:]:
            if (
                first.payload_variant != second.payload_variant
                and first.response_fingerprint == second.response_fingerprint
                and first.indicator == second.indicator
            ):
                score = 95 if first.confidence == second.confidence == "High" else 78
                return Correlation(
                    True, score, "High" if score >= 90 else "Medium",
                    "Two distinct low-sensitivity variants returned the same response fingerprint and indicator.",
                    len(evidence),
                )
    return Correlation(
        False, 0, "Insufficient",
        "Independent, matching evidence from two distinct variants is required.",
        len(evidence),
    )

def confidence_score(items: Iterable[Evidence]) -> Correlation:
    """Public scoring API; deliberately conservative and deterministic."""
    return correlate_evidence(items)


def evidence_to_dict(item: Evidence) -> dict:
    return asdict(item)

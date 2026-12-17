"""Read-only inspection of the built-in low-sensitivity canary inventory."""
from __future__ import annotations

from dataclasses import dataclass
from .autoscan import LFI_PAYLOADS


@dataclass(frozen=True)
class PayloadInfo:
    index: int
    payload: str
    platform: str
    encoding: str
    risk: str
    purpose: str


def inspect_payloads(payloads=None) -> list[PayloadInfo]:
    """Describe known canaries only; arbitrary payloads are rejected."""
    inventory = tuple(LFI_PAYLOADS)
    selected = inventory if payloads is None else tuple(payloads)
    unknown = [item for item in selected if item not in inventory]
    if unknown:
        raise ValueError("Payload Inspector accepts only the built-in low-sensitivity canary inventory.")
    results = []
    for index, payload in enumerate(selected, 1):
        lower = payload.lower()
        platform = "Windows" if "win.ini" in lower else "Unix"
        encoding = "URL-encoded" if any(token in lower for token in ("%2f", "%5c", "%252f", "%255c", "%2e")) else "Plain"
        results.append(PayloadInfo(index, payload, platform, encoding, "Low",
                                  "OS-identification canary; no credentials, secrets, or file writes."))
    return results

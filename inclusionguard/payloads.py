"""Read-only inspection of the built-in low-sensitivity canary inventory."""
from __future__ import annotations

from dataclasses import dataclass
from .autoscan import LFI_PAYLOADS


@dataclass(frozen=True)
class PayloadInfo:
    index: int
    value: str
    family: str
    purpose: str
    risk: str = "low"


class PayloadInspector:
    """Expose metadata for the bundled canaries without adding exploit payloads."""

    @staticmethod
    def inventory() -> tuple[PayloadInfo, ...]:
        result = []
        for index, value in enumerate(LFI_PAYLOADS, 1):
            family = "Windows identification" if "win.ini" in value.lower() else "Unix hostname identification"
            result.append(PayloadInfo(index, value, family,
                                      "Non-sensitive operating-system identification canary"))
        return tuple(result)

    @staticmethod
    def inspect(index: int) -> PayloadInfo:
        items = PayloadInspector.inventory()
        if index < 1 or index > len(items):
            raise IndexError("Payload index is outside the built-in inventory.")
        return items[index - 1]

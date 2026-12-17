"""Validated package-local wordlist loading for InclusionGuard."""
from __future__ import annotations

from pathlib import Path

_DATA = Path(__file__).with_name("data")
WORDLISTS = {
    "parameters": ("inclusion-parameters.txt", "Inert parameter-name candidates"),
    "safe-endpoints": ("safe-endpoints.txt", "Conservative same-origin route candidates"),
    "lfi-safe-canaries": ("lfi-safe-canaries.txt", "Traversal templates for low-sensitivity canary files"),
}
_CANARIES = {
    "{{UNIX_CANARY}}": "etc/hostname",
    "{{WINDOWS_CANARY}}": "Windows/win.ini",
}


def load_wordlist(name: str) -> tuple[str, ...]:
    """Load one allowlisted UTF-8 wordlist, ignoring comments and blank lines."""
    if name not in WORDLISTS:
        raise ValueError(f"Unknown wordlist: {name!r}")
    filename, _description = WORDLISTS[name]
    path = _DATA / filename
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise RuntimeError(f"Could not read bundled wordlist {filename}: {exc}") from exc
    return tuple(line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#"))


def load_lfi_payloads() -> tuple[str, ...]:
    """Expand only known templates to approved low-sensitivity canary paths."""
    templates = load_wordlist("lfi-safe-canaries")
    payloads = []
    for template in templates:
        tokens = [token for token in _CANARIES if token in template]
        if len(tokens) != 1:
            raise RuntimeError("Each LFI entry must contain exactly one approved canary placeholder.")
        token = tokens[0]
        expanded = template.replace(token, _CANARIES[token])
        if "{{" in expanded or "}}" in expanded or expanded.startswith(("/", "\\\\")):
            raise RuntimeError("Unsafe or unresolved token in bundled LFI wordlist.")
        lowered = expanded.lower()
        forbidden = ("passwd", "shadow", "id_rsa", "authorized_keys", "wp-config", ".env", "cloud", "metadata")
        if any(item in lowered for item in forbidden):
            raise RuntimeError("Bundled LFI wordlist contains a disallowed sensitive-file target.")
        payloads.append(expanded)
    if not payloads:
        raise RuntimeError("Bundled LFI canary wordlist is empty.")
    return tuple(payloads)

"""OSINT collection modules. Each module exposes `async def run(query, client, cfg)`
and returns a list[Finding]."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Pivot:
    """A new query the dispatcher should follow up on, derived from a finding."""
    kind: str        # "username" | "email" | "domain" | "ip" | "mac" | "name"
    value: str


@dataclass
class Finding:
    """A single piece of OSINT evidence."""
    source: str                # module/service name, e.g. "crt.sh"
    kind: str                  # e.g. "subdomain", "email", "ip", "geo"
    value: str                 # primary value
    detail: dict[str, Any] = field(default_factory=dict)
    confidence: str = "info"   # info | low | medium | high
    # Cross-reference plumbing. Set by the dispatcher, not by modules.
    parent_query: str | None = None
    depth: int = 0
    # Explicit pivot hints — used by modules that pre-extracted candidates
    # (e.g. a GitHub profile that exposed an email).
    pivots: list[Pivot] = field(default_factory=list)

    def __str__(self) -> str:
        return f"[{self.source}] {self.kind}: {self.value}"

"""Multi-term query parsing and AND/OR/ANY combination logic.

Input syntax:    "term1", "term2", "term3"
- Each term in double quotes.
- Comma + space (or just comma) between terms.
- Empty quotes are ignored.
- If NO quoted terms are detected, the whole input is treated as a single
  bare term so existing single-query usage keeps working.

Operators:
- OR  → union of all findings, no overlap annotation. Raw firehose.
- AND → only findings whose (kind, value) appears under EVERY input term.
        Proof the inputs converge on the same entity.
- ANY → union (same SET of findings as OR), but every finding is tagged
        with `_matched_terms` listing which input terms produced it,
        and the tree view sorts multi-term overlaps to the top. The
        user sees everything — overlaps, non-overlaps, partial overlaps
        — with the overlap structure made visible.
"""
from __future__ import annotations

import re
from typing import Literal

from .modules import Finding

Operator = Literal["OR", "AND", "ANY"]

_QUOTED = re.compile(r'"([^"]*)"')


def parse_terms(raw: str) -> list[str]:
    """Extract terms from the input box.

    Accepted forms, in priority order:
      1. Quoted, comma-separated:  "john smith", "1.1.1.1"
      2. Bare, comma-separated:    john smith, 1.1.1.1   (be forgiving)
      3. Single bare term:         torvalds
    """
    raw = (raw or "").strip()
    if not raw:
        return []
    # 1) quoted terms
    quoted = [m.group(1).strip() for m in _QUOTED.finditer(raw)]
    quoted = [q for q in quoted if q]
    if quoted:
        return quoted
    # 2) bare comma-separated — split, then strip any stray quotes
    if "," in raw:
        parts = [p.strip().strip('"').strip("'") for p in raw.split(",")]
        parts = [p for p in parts if p]
        if len(parts) >= 2:
            return parts
    # 3) single term
    return [raw]


def _norm_key(f: Finding) -> tuple[str, str]:
    """Normalized identity for set-style combination."""
    return (f.kind, (f.value or "").strip().lower())


def combine(
    per_term: dict[str, list[Finding]],
    operator: Operator,
) -> list[Finding]:
    """Combine per-term finding lists by the chosen operator.

    `per_term` maps root query → its findings (already including any
    cross-referenced descendants from the BFS walk).
    """
    if not per_term:
        return []

    # First build the (kind, value)-keyed bucket regardless of operator —
    # we need it for ANY/AND filtering and for matched-term annotation.
    by_key: dict[tuple[str, str], list[tuple[str, Finding]]] = {}
    for term, findings in per_term.items():
        for f in findings:
            by_key.setdefault(_norm_key(f), []).append((term, f))

    # Compute the set of terms that produced each identity. ANY uses this
    # for its [N/M] badges; AND uses it as the filter test.
    terms_by_key: dict[tuple[str, str], set[str]] = {
        k: {t for (t, _) in entries} for k, entries in by_key.items()
    }

    if operator == "AND":
        required = set(per_term.keys())
        kept: list[Finding] = []
        for k, entries in by_key.items():
            if terms_by_key[k] >= required:
                rep = entries[0][1]
                rep.detail["_matched_terms"] = sorted(terms_by_key[k])
                kept.append(rep)
        return kept

    # OR + ANY: same SET of findings, but ANY annotates each with the
    # list of input terms it came from so the TUI can render overlap
    # badges and sort multi-term findings first.
    out: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()  # (kind, value, source) dedup
    for findings in per_term.values():
        for f in findings:
            key = (f.kind, (f.value or "").lower(), f.source)
            if key in seen:
                continue
            seen.add(key)
            if operator == "ANY":
                f.detail["_matched_terms"] = sorted(terms_by_key[_norm_key(f)])
            out.append(f)
    return out

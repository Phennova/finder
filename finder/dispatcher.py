"""Recursive cross-reference dispatcher.

A query produces findings; each finding can produce pivots (new queries);
we BFS up to `max_depth` levels, deduping by lowercased query string.
"""
from __future__ import annotations

import asyncio
from typing import Awaitable, Callable

import httpx

from .config import Config
from .modules import Finding
from .modules import devices as devices_mod
from .modules import domain as domain_mod
from .modules import email as email_mod
from .modules import ip as ip_mod
from .modules import mac as mac_mod
from .modules import name as name_mod
from .modules import username as username_mod
from .pivot import extract_pivots

ModRunner = Callable[[str, httpx.AsyncClient, Config], Awaitable[list[Finding]]]

# (module_id, display_name, runner) — module_id matches the toggles in the TUI.
MODULES: tuple[tuple[str, str, ModRunner], ...] = (
    ("email",    "Email",    email_mod.run),
    ("ip",       "IP",       ip_mod.run),
    ("mac",      "MAC",      mac_mod.run),
    ("username", "Username", username_mod.run),
    ("domain",   "Domain",   domain_mod.run),
    ("name",     "Name",     name_mod.run),
    ("devices",  "Devices",  devices_mod.run),
)


# ---- per-pivot module gating -------------------------------------------
# A pivot of `kind=ip` only needs the IP module. This lets follow-up queries
# skip irrelevant probes — otherwise a single domain hit would re-run all
# username probes for every subdomain. Massive cost saving.
#
# Username and email pivots also enable the devices module so the
# GitHub-keys + PGP-keyserver chain runs at each new handle / email we
# discover during the BFS.
PIVOT_MODULES: dict[str, set[str]] = {
    "ip":       {"ip"},
    "mac":      {"mac"},
    "email":    {"email", "devices"},
    "domain":   {"domain"},
    "username": {"username", "devices"},
    "name":     {"name"},
}


# ---- limits — per-finding pivot caps to stop combinatorial blowups -----
# crt.sh on `google.com` returns ~50k subdomain certs. We pick the top
# unique pivots per finding-source per depth level.
MAX_PIVOTS_PER_FINDING = 4
MAX_PIVOTS_PER_SOURCE_PER_DEPTH = 25


def _dispatch_single(
    query: str, cfg: Config, client: httpx.AsyncClient,
    pivot_kind_hint: str | None = None,
) -> list[Awaitable[tuple[str, list[Finding]]]]:
    """Build the per-module tasks for a single query."""
    allowed = PIVOT_MODULES.get(pivot_kind_hint or "", None)

    async def _wrap(label: str, coro: Awaitable[list[Finding]]) -> tuple[str, list[Finding]]:
        try:
            return label, await coro
        except Exception:
            return label, []

    tasks: list[Awaitable[tuple[str, list[Finding]]]] = []
    for mod_id, label, runner in MODULES:
        # User-disabled module → skip.
        if cfg.enabled_modules and mod_id not in cfg.enabled_modules:
            continue
        # Pivot kind hint → skip irrelevant modules.
        if allowed is not None and mod_id not in allowed:
            continue
        tasks.append(_wrap(label, runner(query, client, cfg)))
    return tasks


async def dispatch(
    root_query: str,
    cfg: Config,
    client: httpx.AsyncClient,
    progress: Callable[[str], None] | None = None,
    max_depth: int = 1,
) -> list[Finding]:
    """BFS over (query, depth). Findings carry parent_query + depth for
    later display as a graph."""
    visited: set[str] = set()
    queue: list[tuple[str, int, str | None, str | None]] = [
        # (query, depth, parent_query, pivot_kind_hint)
        (root_query, 0, None, None),
    ]
    all_findings: list[Finding] = []

    while queue:
        # Drain the current depth's queue into one batch.
        batch = queue
        queue = []
        # Dedup against everything we've seen.
        dedup_batch: list[tuple[str, int, str | None, str | None]] = []
        for q, d, parent, hint in batch:
            key = (q or "").strip().lower()
            if not key or key in visited:
                continue
            visited.add(key)
            dedup_batch.append((q, d, parent, hint))
        if not dedup_batch:
            continue

        if progress:
            depth_now = dedup_batch[0][1]
            preview = [q for (q, _, _, _) in dedup_batch[:5]]
            progress(
                f"depth {depth_now}: {len(dedup_batch)} quer"
                f"{'y' if len(dedup_batch) == 1 else 'ies'} "
                f"{preview}"
            )

        # Run every query in the batch concurrently.
        async def _run_one(
            q: str, d: int, parent: str | None, hint: str | None,
        ) -> tuple[str, int, str | None, list[Finding]]:
            mod_tasks = _dispatch_single(q, cfg, client, hint)
            findings: list[Finding] = []
            for fut in asyncio.as_completed(mod_tasks):
                _, res = await fut
                findings.extend(res)
            return q, d, parent, findings

        batch_results = await asyncio.gather(*[
            _run_one(q, d, parent, hint) for (q, d, parent, hint) in dedup_batch
        ])

        for q, d, parent, findings in batch_results:
            if progress:
                progress(f"  ↳ {q}: {len(findings)} findings")
            # Tag findings with lineage.
            for f in findings:
                f.parent_query = parent
                f.depth = d
                all_findings.append(f)

            # Stop recursing once we hit max_depth.
            if d >= max_depth:
                continue

            # Extract pivots, capped to keep the search bounded.
            per_source: dict[str, int] = {}
            pivots_seen: set[tuple[str, str]] = set()
            for f in findings:
                cap_for_finding = 0
                for p in extract_pivots(f, subject=q):
                    if cap_for_finding >= MAX_PIVOTS_PER_FINDING:
                        break
                    key = (p.kind, p.value.lower().strip())
                    if key in pivots_seen or not p.value:
                        continue
                    if per_source.get(f.source, 0) >= MAX_PIVOTS_PER_SOURCE_PER_DEPTH:
                        break
                    if p.value.lower().strip() in visited:
                        continue
                    pivots_seen.add(key)
                    per_source[f.source] = per_source.get(f.source, 0) + 1
                    cap_for_finding += 1
                    queue.append((p.value, d + 1, q, p.kind))

    return all_findings

"""Search-engine-mediated social discovery.

The big anti-bot platforms (Twitter/X, Instagram, TikTok, Facebook, LinkedIn,
Threads) block direct probing — every URL serves a 200 login wall regardless
of whether the handle exists. We can't tell from the response.

But these sites are heavily indexed by search engines. The same way Google
shows you someone's Twitter / LinkedIn / Instagram when you search their
name, we ask a search engine and parse profile URLs out of the SERP.

We deliberately *avoid* the `site:a OR site:b OR …` operator chain — Bing
and DDG read it as a scraping signature and silently return an empty SERP
(verified empirically). Instead we run a handful of natural keyword-framed
queries: `"<subject>"`, `"<subject>" twitter instagram`, etc. Search engines
already rank LinkedIn / Twitter / Instagram profiles highly for these, so
they appear in the organic results.
"""
from __future__ import annotations

import asyncio
import re
import urllib.parse

import httpx

from ..config import Config
from ..privacy import build_search_client
from ..search_backends import search
from . import Finding, Pivot


# (display name, domain match, profile path regex extracting the handle)
# `profile_path` is matched against the parsed URL path; group 1 = the handle.
PLATFORMS: tuple[tuple[str, tuple[str, ...], re.Pattern[str]], ...] = (
    ("Twitter/X",  ("twitter.com", "x.com"),     re.compile(r"^/([^/?#]+)/?$")),
    ("Instagram",  ("instagram.com",),           re.compile(r"^/([^/?#]+)/?$")),
    ("TikTok",     ("tiktok.com",),              re.compile(r"^/@([^/?#]+)/?$")),
    ("LinkedIn",   ("linkedin.com",),            re.compile(r"^/in/([^/?#]+)/?$")),
    ("Facebook",   ("facebook.com",),            re.compile(r"^/(?!pages?/|sharer/|dialog/|events/|groups/|watch/|marketplace/|story\.php)([^/?#]+)/?$")),
    ("Threads",    ("threads.net",),             re.compile(r"^/@([^/?#]+)/?$")),
)


_NON_PROFILE_HANDLES = {
    # paths that look like handles but aren't profiles
    "i", "home", "explore", "search", "messages", "login", "signup", "help",
    "settings", "notifications", "compose", "intent", "share", "tos", "privacy",
    "about", "jobs", "press", "developers", "directory", "people", "company",
    "school", "groups", "events", "pages", "watch", "marketplace", "gaming",
    "p", "tag", "tv", "trending", "live", "music", "discover", "foryou",
}


def _domain_match(host: str, domains: tuple[str, ...]) -> bool:
    h = (host or "").lower().lstrip(".")
    if h.startswith("www."):
        h = h[4:]
    if h.startswith("m."):
        h = h[2:]
    return any(h == d or h.endswith("." + d) for d in domains)


def _parse_profile(url: str) -> tuple[str, str] | None:
    """Return (platform_name, extracted_handle) if URL looks like a profile."""
    try:
        p = urllib.parse.urlparse(url)
    except Exception:
        return None
    host = (p.hostname or "")
    for name, domains, path_re in PLATFORMS:
        if not _domain_match(host, domains):
            continue
        m = path_re.match(p.path)
        if not m:
            continue
        handle = m.group(1).strip()
        if not handle or handle.lower() in _NON_PROFILE_HANDLES:
            continue
        if len(handle) < 2 or len(handle) > 50:
            continue
        return name, handle
    return None


def _build_queries(subject: str, kind: str) -> list[str]:
    """A few non-`site:` queries that, in practice, surface social profiles
    in the natural SERP. Bing (and DDG) silently strip results when they
    see a long `site:a OR site:b OR …` chain — it reads as a scraping
    signature. Plain queries with platform keywords sail through.
    """
    if kind == "username":
        return [
            f'"@{subject}"',                 # direct mentions on X / IG / Threads
            f'"{subject}" twitter instagram', # X / IG profiles
            f'"{subject}" linkedin tiktok',   # LinkedIn / TikTok
        ]
    # name mode
    return [
        f'"{subject}"',                       # LinkedIn ranks here naturally
        f'"{subject}" twitter instagram',
        f'"{subject}" linkedin facebook',
        f'"{subject}" tiktok threads',
    ]


def _score_match(kind: str, subject: str, extracted: str,
                 title: str, snippet: str) -> str:
    """Confidence for a discovered social profile: 'high' | 'medium' | 'low'.
    Callers drop 'low'.

    username mode:
      - extracted handle == subject  → high
      - subject appears in title/snippet → medium
    name mode:
      - all name tokens in title/snippet AND a name token in the profile
        handle/slug → medium. The title/snippet alone is SEO-controllable, so
        requiring the handle to corroborate kills wrong-person matches for
        common names.
    """
    subject_l = subject.lower().lstrip("@")
    ext_l = extracted.lower()
    blob = (title + " " + snippet).lower()
    if kind == "username":
        if ext_l == subject_l:
            return "high"
        if subject_l in blob:
            return "medium"
        return "low"
    # name mode
    tokens = [t for t in subject_l.split() if len(t) > 1]
    if not tokens or not all(t in blob for t in tokens):
        return "low"
    if any(t in ext_l for t in tokens):
        return "medium"
    return "low"


async def probe(
    client: httpx.AsyncClient,
    subject: str,
    kind: str,
    cfg: Config,
    *,
    max_per_platform: int = 3,
) -> list[Finding]:
    """Run a few keyword-framed searches, dedupe URLs, parse profile URLs."""
    all_results: list[tuple[str, str, str, str]] = []  # backend, title, url, snippet
    seen_urls_for_backend: set[str] = set()
    last_backend = ""
    # Dedicated client so `cfg.search_proxy` can bypass Tor for SE queries.
    async with build_search_client(cfg) as search_client:
        for q in _build_queries(subject, kind):
            backend, results = await search(search_client, q, max_results=15)
            if not results:
                await asyncio.sleep(0.3)
                continue
            last_backend = backend or last_backend
            for (title, url, snippet) in results:
                if url in seen_urls_for_backend:
                    continue
                seen_urls_for_backend.add(url)
                all_results.append((backend, title, url, snippet))
            await asyncio.sleep(0.3)
    if not all_results:
        return []

    findings: list[Finding] = []
    per_platform: dict[str, int] = {}
    seen_urls: set[str] = set()

    for (backend, title, url, snippet) in all_results:
        parsed = _parse_profile(url)
        if not parsed:
            continue
        platform, extracted = parsed
        if url in seen_urls:
            continue
        if per_platform.get(platform, 0) >= max_per_platform:
            continue

        confidence = _score_match(kind, subject, extracted, title, snippet)
        if confidence == "low":
            continue

        seen_urls.add(url)
        per_platform[platform] = per_platform.get(platform, 0) + 1
        f = Finding(
            source=f"{platform}-via-{backend}",
            kind="account",
            value=url,
            detail={
                "url": url,
                "handle": extracted,
                "title": title,
                "snippet": snippet,
                "discovered_via": f"search engine ({backend})",
                "match_query": subject,
            },
            confidence=confidence,
        )
        # The handle we extracted is itself pivot-worthy: it's a real
        # username for the social platform that we can carry into other
        # username probes.
        f.pivots.append(Pivot("username", extracted))
        findings.append(f)
    return findings

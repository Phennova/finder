"""Real-name OSINT.

Strategy: actually fetch search engines, parse results, and only emit
findings when there is real text content on the page. Falls back across
DuckDuckGo → SearXNG → Mojeek when one is rate-limited.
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
from . import social_search

# Unicode-aware: starts with a letter, then letters/spaces/apostrophes/
# hyphens/dots — so non-Latin names (Cyrillic, CJK, Arabic, …) are accepted.
# Leading-letter anchor keeps IPs/domains/emails out (they start with a digit
# or contain '@'/'.' without a space).
_NAME_RE = re.compile(r"^[^\W\d_][\w' .\-]{1,79}$", re.UNICODE)
_HANDLE_RE = re.compile(r"^[A-Za-z0-9_.\-]{2,40}$")


def _is_name(query: str) -> bool:
    q = query.strip()
    return bool(_NAME_RE.match(q)) and " " in q


def _is_handle(s: str) -> bool:
    return bool(_HANDLE_RE.match(s))


# ---- People-search aggregators -------------------------------------------

_TT_HIT = re.compile(
    r'<a[^>]+href="(/(?:name|p)/[^"]+)"[^>]*>([^<]{3,80})</a>',
    re.I,
)
_TT_CITY = re.compile(r'(?:Lived|Lives) in[^<]*<[^>]+>([^<]+)<', re.I)
_TT_AGE = re.compile(r'(\d{2,3})\s*years?\s*old', re.I)


async def _thatsthem(
    client: httpx.AsyncClient, name: str,
) -> list[Finding]:
    slug = urllib.parse.quote_plus(name.replace(" ", "-"))
    url = f"https://thatsthem.com/name/{slug}"
    try:
        r = await client.get(url, timeout=15.0)
    except Exception:
        return []
    if r.status_code != 200 or not r.text:
        return []
    body = r.text
    if "No Results Found" in body or "no results" in body.lower()[:4096]:
        return []

    out: list[Finding] = []
    seen: set[str] = set()
    chunks = re.split(r'<div[^>]+class="[^"]*(?:result|person|profile-card)[^"]*"', body)[1:8]
    for chunk in chunks:
        m = _TT_HIT.search(chunk)
        if not m:
            continue
        link = "https://thatsthem.com" + m.group(1)
        display = m.group(2).strip()
        if link in seen:
            continue
        seen.add(link)
        detail: dict = {"url": link, "name": display}
        if cm := _TT_CITY.search(chunk):
            detail["location"] = cm.group(1).strip()
        if am := _TT_AGE.search(chunk):
            detail["age"] = am.group(1)
        out.append(Finding(
            source="ThatsThem",
            kind="person",
            value=display,
            detail=detail,
            confidence="medium",
        ))
    return out


# ---- main runner ---------------------------------------------------------

def _profile_pivots(url: str,
                    name_tokens: list[str] | None = None) -> list[Pivot]:
    """Recognize known profile URLs and emit explicit username pivots.

    When `name_tokens` is provided (name-mode search), the extracted handle
    must contain at least one name token — otherwise an unrelated profile that
    merely ranked for the name (e.g. github.com/marketingguru for a "John
    Smith" search) would be probed as if it were the subject. This mirrors the
    handle-corroboration rule in social_search's name-mode scorer.
    """
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return []
    host = (parsed.hostname or "").lower()
    path = parsed.path.strip("/")
    if not path:
        return []
    first = path.split("/")[0]
    pivots: list[Pivot] = []
    if host == "github.com" and _is_handle(first):
        pivots.append(Pivot("username", first))
    elif host in ("twitter.com", "x.com") and _is_handle(first):
        pivots.append(Pivot("username", first))
    elif host.endswith("linkedin.com") and "/in/" in url:
        handle = url.split("/in/", 1)[1].split("/")[0].split("?")[0]
        if _is_handle(handle):
            pivots.append(Pivot("username", handle))
    elif host.endswith(("mastodon.social", "fosstodon.org", "hachyderm.io",
                        "infosec.exchange")) and first.startswith("@"):
        h = first.lstrip("@")
        if _is_handle(h):
            pivots.append(Pivot("username", h))
    elif host == "dev.to" and _is_handle(first):
        pivots.append(Pivot("username", first))
    elif host.endswith("reddit.com") and path.startswith("user/"):
        h = path.split("/", 2)[1]
        if _is_handle(h):
            pivots.append(Pivot("username", h))
    # Name-mode corroboration: the handle must echo a name token, else this is
    # an unrelated profile that merely ranked for the name.
    if name_tokens:
        pivots = [p for p in pivots
                  if any(t in p.value.lower() for t in name_tokens)]
    return pivots


async def run(
    query: str, client: httpx.AsyncClient, cfg: Config,
) -> list[Finding]:
    if not _is_name(query):
        return []
    if not cfg.is_enabled("name"):
        return []

    name = query.strip()
    name_tokens = [t for t in name.lower().split() if len(t) > 1]
    quoted = f'"{name}"'

    # Run a small, targeted set of queries SERIALLY (not concurrently) so
    # the search backends don't rate-limit us. Each query falls back
    # DDG → SearXNG → Mojeek if the primary refuses.
    sub_queries = [
        quoted,
        f'{quoted} (github OR gitlab OR linkedin)',
        f'{quoted} email contact',
    ]

    all_results: list[tuple[str, str, str, str]] = []   # (backend, title, url, snippet)
    seen_urls: set[str] = set()

    # Search engines get their own client — so when `cfg.search_proxy` is
    # "direct" (set by --search-direct), Bing/DDG bypass the Tor proxy
    # even though the rest of this module's HTTP still uses `client`.
    async with build_search_client(cfg) as search_client:
        for sq in sub_queries:
            backend, results = await search(search_client, sq, max_results=8)
            if not results:
                continue
            for (title, url, snippet) in results:
                if url in seen_urls:
                    continue
                seen_urls.add(url)
                all_results.append((backend, title, url, snippet))
            await asyncio.sleep(0.6)

    findings: list[Finding] = []
    for (backend, title, url, snippet) in all_results:
        if not title or not url:
            continue
        # We require actual content — either a non-trivial title or snippet.
        if len(title) < 3 and len(snippet) < 3:
            continue
        f = Finding(
            source=backend,
            kind="search_result",
            value=title,
            detail={"url": url, "snippet": snippet, "title": title},
            confidence="medium",
        )
        f.pivots.extend(_profile_pivots(url, name_tokens))
        findings.append(f)

    # People-search aggregators — best-effort, often Cloudflare-blocked.
    tt = await _thatsthem(client, name)
    findings.extend(tt)

    # Search-engine-mediated social discovery: pull Twitter/X, Instagram,
    # TikTok, LinkedIn, Facebook, Threads profile URLs out of the indexed
    # results. These platforms 200-shield direct probes, so this is the
    # only way to surface them — the same technique Google uses.
    if cfg.is_enabled("social_search"):
        findings.extend(await social_search.probe(client, name, "name", cfg))

    return findings

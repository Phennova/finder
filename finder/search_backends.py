"""Search-engine backends with automatic fallback.

Empirical reliability (May 2026):
- DuckDuckGo's html endpoint returns clean, *relevant* organic results —
  including social profiles — for people/handle queries. Occasionally shows an
  anomaly interstitial under heavy load (we fall back to Bing when it does).
- Bing returns HTML reliably, BUT for many people/social queries it serves a
  degraded, generic SERP to non-browser clients (anti-scraping): e.g. a name
  search yields generic encyclopedia/baby-name pages while the subject's actual
  Instagram/Facebook are absent. Those results are non-empty, so a Bing-first
  order silently crowded out DuckDuckGo's good ones. Bing is now the fallback.
- Mojeek 403s after a couple of requests.
- Public SearXNG instances are mostly rate-limited or down.

Fallback order:  DuckDuckGo  →  Bing  →  Mojeek

Each backend returns (title, url, snippet) tuples or [] on failure.
The first non-empty result wins per query.
"""
from __future__ import annotations

import asyncio
import base64
import html as html_lib
import re
import urllib.parse

import httpx


SearchResult = tuple[str, str, str]


# Per-request UA override for search backends.
#
# WHY: search engines (Bing especially) serve a stripped/empty SERP to UAs
# that *claim* to be Chrome but don't send the Chrome-specific client-hint
# headers (Sec-Ch-Ua, Sec-Ch-Ua-Mobile, Sec-Ch-Ua-Platform). httpx doesn't
# send those by default, so Bing flags the request as bot-like and returns
# a basic page with zero `b_algo` result blocks. Firefox and Safari UAs
# don't trigger that check, so we use one of those exclusively for
# search-engine traffic.
#
# The rest of the tool (privacy.random_user_agent) still rotates across
# the full pool — only this module is fixed.
_SEARCH_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_6) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Safari/605.1.15"
)


def _search_headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    h = {
        "User-Agent": _SEARCH_UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
    }
    if extra:
        h.update(extra)
    return h


def _strip(s: str) -> str:
    return re.sub(r"<[^>]+>", "", s).strip()


def _unescape(s: str) -> str:
    return html_lib.unescape(s)


# ---- Bing -----------------------------------------------------------------

_BING_H2 = re.compile(
    r'<h2[^>]*>(?:<[^>]+>)*<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
    re.DOTALL | re.I,
)
# Snippet candidates in each result tile.
_BING_SNIPPET = re.compile(
    r'<p[^>]*class="[^"]*(?:b_lineclamp|b_paractl|b_algoSlug)[^"]*"[^>]*>(.*?)</p>',
    re.DOTALL | re.I,
)
# Block boundary so we associate a snippet with the right h2.
_BING_ALGO = re.compile(r'<li class="b_algo"[^>]*>(.*?)(?=<li class="b_algo"|</ol)',
                         re.DOTALL | re.I)
_BING_U_A1 = re.compile(r'[?&]u=a1([A-Za-z0-9_-]+)')


def _decode_bing_url(href: str) -> str:
    """Bing wraps real URLs in /ck/a?...&u=a1<base64>. Unwrap if present."""
    href = _unescape(href)
    if "bing.com/ck/a" not in href:
        return href
    m = _BING_U_A1.search(href)
    if not m:
        return href
    raw = m.group(1) + "=" * (-len(m.group(1)) % 4)
    try:
        return base64.urlsafe_b64decode(raw).decode("utf-8", "replace")
    except Exception:
        return href


async def bing(client: httpx.AsyncClient, q: str) -> list[SearchResult]:
    try:
        r = await client.get(
            "https://www.bing.com/search",
            params={"q": q, "form": "QBLH"},
            headers=_search_headers(),
            timeout=15.0,
        )
    except Exception:
        return []
    if r.status_code != 200 or not r.text:
        return []
    body = r.text
    out: list[SearchResult] = []
    for block_m in _BING_ALGO.finditer(body):
        block = block_m.group(1)
        title_m = _BING_H2.search(block)
        if not title_m:
            continue
        url = _decode_bing_url(title_m.group(1))
        # filter out bing-internal URLs that didn't unwrap
        if "bing.com/ck/a" in url:
            continue
        title = _strip(_unescape(title_m.group(2)))
        snippet = ""
        sm = _BING_SNIPPET.search(block)
        if sm:
            snippet = _strip(_unescape(sm.group(1)))
        if url and title:
            out.append((title, url, snippet))
    return out


# ---- DuckDuckGo HTML ------------------------------------------------------

_DDG_PAIR = re.compile(
    r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>'
    r'.*?<a[^>]+class="result__snippet"[^>]*>(.*?)</a>',
    re.DOTALL | re.I,
)


def _ddg_unwrap(href: str) -> str:
    href = _unescape(href)
    if "uddg=" in href:
        try:
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(href).query)
            t = qs.get("uddg", [None])[0]
            if t:
                return urllib.parse.unquote(t)
        except Exception:
            pass
    return href


async def ddg(client: httpx.AsyncClient, q: str) -> list[SearchResult]:
    try:
        r = await client.get(
            "https://html.duckduckgo.com/html/",
            params={"q": q, "kl": "us-en"},
            headers=_search_headers({"Referer": "https://duckduckgo.com/"}),
            timeout=15.0,
        )
    except Exception:
        return []
    if r.status_code != 200 or not r.text:
        return []
    body = r.text
    if "anomaly" in body[:2048].lower() or "anomaly-modal" in body:
        return []
    out: list[SearchResult] = []
    for m in _DDG_PAIR.finditer(body):
        url = _ddg_unwrap(m.group(1))
        title = _strip(_unescape(m.group(2)))
        snippet = _strip(_unescape(m.group(3)))
        if url and title:
            out.append((title, url, snippet))
    return out


# ---- Mojeek HTML ---------------------------------------------------------

_MOJEEK_PAIR = re.compile(
    r'<a[^>]+class="ob"[^>]+href="([^"]+)"[^>]*>(.*?)</a>'
    r'.*?<p[^>]+class="s"[^>]*>(.*?)</p>',
    re.DOTALL | re.I,
)


async def mojeek(client: httpx.AsyncClient, q: str) -> list[SearchResult]:
    try:
        r = await client.get(
            "https://www.mojeek.com/search",
            params={"q": q},
            headers=_search_headers(),
            timeout=15.0,
        )
    except Exception:
        return []
    if r.status_code != 200 or not r.text:
        return []
    out: list[SearchResult] = []
    for m in _MOJEEK_PAIR.finditer(r.text):
        url = _unescape(m.group(1))
        title = _strip(_unescape(m.group(2)))
        snippet = _strip(_unescape(m.group(3)))
        if url and title:
            out.append((title, url, snippet))
    return out


# ---- meta-runner ---------------------------------------------------------

async def search(
    client: httpx.AsyncClient, q: str, max_results: int = 12,
) -> tuple[str, list[SearchResult]]:
    """Try backends in priority order. First non-empty wins.

    `client` should be a search-flavoured client (built via
    `privacy.build_search_client`) so search engines aren't routed
    through Tor — Tor exits get anomaly-walled by Bing and DDG."""
    for name, fn in (("DuckDuckGo", ddg),
                     ("Bing", bing),
                     ("Mojeek", mojeek)):
        results = await fn(client, q)
        if results:
            return name, results[:max_results]
        await asyncio.sleep(0.4)
    return "", []


async def looks_blocked(client: httpx.AsyncClient) -> bool:
    """One-shot probe: do search engines seem to be returning anomaly/empty
    pages? Used to surface "your egress is blocked by search engines" to
    the user. Returns True if both Bing AND DDG come back empty for a
    trivially-popular query."""
    bing_r = await bing(client, "wikipedia")
    if bing_r:
        return False
    await asyncio.sleep(0.3)
    ddg_r = await ddg(client, "wikipedia")
    return not ddg_r

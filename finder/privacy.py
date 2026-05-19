"""Privacy helpers: scrubbed HTTP client, UA rotation, DoH resolver."""
from __future__ import annotations

import random
from typing import Optional

import httpx

from .config import Config

# Common modern-browser UAs. Rotated per-request so a single session
# doesn't fingerprint via a static UA.
_USER_AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_6) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
)


def random_user_agent() -> str:
    return random.choice(_USER_AGENTS)


def build_client(cfg: Config) -> httpx.AsyncClient:
    """Main HTTP client for OSINT requests — routes via cfg.proxy."""
    return _build(cfg.proxy, cfg.timeout)


def build_search_client(cfg: Config) -> httpx.AsyncClient:
    """Client for search-engine traffic. Honours `cfg.search_proxy`
    (which is `proxy` by default, but can be overridden with
    `--search-direct` so Bing/DDG aren't routed through Tor)."""
    return _build(cfg.effective_search_proxy(), cfg.timeout)


def _build(proxy: Optional[str], timeout: float) -> httpx.AsyncClient:
    headers = {
        "User-Agent": random_user_agent(),
        "Accept": "text/html,application/json,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        # Explicitly drop identifying hints.
        "DNT": "1",
        "Sec-GPC": "1",
    }
    transport_kwargs: dict = {}
    if proxy:
        transport_kwargs["proxy"] = proxy
    return httpx.AsyncClient(
        headers=headers,
        timeout=timeout,
        follow_redirects=True,
        cookies=None,
        http2=False,
        **transport_kwargs,
    )


async def doh_resolve(
    client: httpx.AsyncClient,
    cfg: Config,
    name: str,
    rrtype: str = "A",
) -> list[str]:
    """Resolve a name via DNS-over-HTTPS. Returns list of answer strings.
    Avoids leaking queries to the system resolver / ISP."""
    if not cfg.use_doh:
        # Fall back to system resolver via dnspython.
        try:
            import dns.resolver
            answers = dns.resolver.resolve(name, rrtype, lifetime=cfg.timeout)
            return [r.to_text() for r in answers]
        except Exception:
            return []

    endpoint = random.choice(cfg.doh_endpoints)
    try:
        r = await client.get(
            endpoint,
            params={"name": name, "type": rrtype},
            headers={"Accept": "application/dns-json"},
        )
        if r.status_code != 200:
            return []
        data = r.json()
        return [a.get("data", "") for a in data.get("Answer", []) if a.get("data")]
    except Exception:
        return []


def scrub_proxy_for_display(proxy: Optional[str]) -> str:
    if not proxy:
        return "direct (NO proxy — your IP is visible to remote services)"
    if "9050" in proxy or "tor" in proxy.lower():
        return f"{proxy}  [Tor]"
    return proxy

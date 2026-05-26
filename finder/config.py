from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Config:
    """Runtime configuration. Privacy-relevant flags live here."""

    proxy: Optional[str] = None
    # Egress for search-engine queries (Bing, DDG, Mojeek). When `None`
    # we use `proxy` like everything else. Set this to "direct" to
    # bypass the proxy *only* for search engines — useful with --tor,
    # since Tor exits are pre-emptively blocked by Bing/DDG and the
    # search step would otherwise silently return zero results.
    # Privacy trade-off: search engines see "this client ran a query
    # for X"; the actual investigation targets still go via Tor.
    search_proxy: Optional[str] = None
    timeout: float = 15.0
    use_doh: bool = True
    # Public DoH resolvers (rotated). Both support the JSON API
    # (?name=&type= with Accept: application/dns-json) and are verified
    # reachable. Quad9 was dropped: its :5053 port is firewalled on many
    # networks and its :443 endpoint returns HTTP 505 to this request shape,
    # so — being chosen at random per lookup — it silently failed ~1/3 of
    # DNS queries.
    doh_endpoints: tuple[str, ...] = (
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/resolve",
    )
    # Selected modules — set by the TUI. Empty means "all".
    enabled_modules: set[str] = field(default_factory=set)

    def is_enabled(self, module: str) -> bool:
        return not self.enabled_modules or module in self.enabled_modules

    def effective_search_proxy(self) -> Optional[str]:
        """The proxy actually used for search backends.
        'direct' literal → no proxy. None → fall back to `proxy`."""
        if self.search_proxy == "direct":
            return None
        if self.search_proxy is None:
            return self.proxy
        return self.search_proxy

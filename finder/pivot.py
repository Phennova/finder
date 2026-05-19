"""Cross-reference engine: convert findings into follow-up queries.

The dispatcher BFS-walks findings → pivots → new findings, bounded by
a max depth so a single popular domain doesn't explode into thousands
of subdomain lookups."""
from __future__ import annotations

import re
from urllib.parse import urlparse

from .modules import Finding, Pivot


_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


def _parent_domain(host: str) -> str | None:
    host = host.strip().rstrip(".").lower()
    if not host or "." not in host:
        return None
    parts = host.split(".")
    # Keep last two labels for the registrable domain. This is a heuristic;
    # ccTLD second-levels like co.uk will overshoot, but for OSINT pivots
    # that's acceptable — false positives just dedupe out.
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def _url_host(maybe_url: str) -> str | None:
    if not maybe_url:
        return None
    if "://" not in maybe_url:
        maybe_url = "http://" + maybe_url
    try:
        h = urlparse(maybe_url).hostname
        return h.lower() if h else None
    except Exception:
        return None


def extract_pivots(f: Finding) -> list[Pivot]:
    """Return new (kind, value) queries the finding suggests."""
    out: list[Pivot] = list(f.pivots)  # modules may pre-populate

    kind = f.kind
    val = (f.value or "").strip()

    # DNS records → pivot to the resolved target
    if kind in ("a", "aaaa"):
        if val:
            out.append(Pivot("ip", val))
    elif kind in ("ns", "cname"):
        # Resolve the exact host. Do NOT recurse into the parent —
        # NS/CNAME usually point at upstream infrastructure (cloudflare,
        # awsdns) whose own subdomain map isn't relevant to the subject.
        host = val.rstrip(".")
        if host:
            out.append(Pivot("domain", host))
    elif kind == "mx":
        parts = val.split()
        host = (parts[-1] if parts else val).rstrip(".")
        if host:
            # MX hosts often live on the same registrable domain as the
            # subject (e.g. mail.example.com → example.com), so the
            # parent IS useful here.
            out.append(Pivot("domain", host))
            d = _parent_domain(host)
            if d and d != host:
                out.append(Pivot("domain", d))

    # Reverse DNS hostname → resolve as domain
    elif kind == "rdns":
        host = val.rstrip(".")
        d = _parent_domain(host)
        if d:
            out.append(Pivot("domain", d))

    # Cert-transparency / passive-DNS subdomains → resolve & header-fingerprint
    elif kind in ("subdomain", "passive_dns"):
        host = val.rstrip(".")
        if host and "." in host:
            out.append(Pivot("domain", host))

    # Gravatar profile → linked URLs (sites) + linked accounts (usernames)
    elif kind == "profile":
        for entry in f.detail.get("urls") or []:
            u = entry.get("value") if isinstance(entry, dict) else entry
            host = _url_host(u or "")
            if host:
                d = _parent_domain(host)
                if d:
                    out.append(Pivot("domain", d))
        for acc in f.detail.get("accounts") or []:
            if isinstance(acc, dict):
                uname = acc.get("username") or acc.get("display")
                if uname:
                    out.append(Pivot("username", str(uname)))

    # WHOIS contact emails → pivot
    elif kind == "whois":
        emails = f.detail.get("emails") or []
        if isinstance(emails, str):
            emails = [emails]
        for e in emails or []:
            if isinstance(e, str) and _EMAIL_RE.fullmatch(e.strip()):
                out.append(Pivot("email", e.strip()))

    # Search-result snippets often contain emails / usernames / hosts
    elif kind == "search_result":
        snippet = " ".join([
            str(f.detail.get("title") or ""),
            str(f.detail.get("snippet") or ""),
        ])
        for m in _EMAIL_RE.findall(snippet):
            out.append(Pivot("email", m))
        host = _url_host(f.detail.get("url") or "")
        if host:
            d = _parent_domain(host)
            if d:
                out.append(Pivot("domain", d))

    # Social account: extracted bio fields can yield emails / domains
    elif kind == "account":
        bio = " ".join(str(v) for v in [
            f.detail.get("bio"), f.detail.get("name"),
            f.detail.get("website"), f.detail.get("location"),
        ] if v)
        for m in _EMAIL_RE.findall(bio):
            out.append(Pivot("email", m))
        host = _url_host(f.detail.get("website") or "")
        if host:
            d = _parent_domain(host)
            if d:
                out.append(Pivot("domain", d))

    # Email parts → username (local-part) + domain
    elif kind == "email_parts":
        local = f.detail.get("local")
        domain = f.detail.get("domain")
        if local:
            out.append(Pivot("username", str(local)))
        if domain:
            out.append(Pivot("domain", str(domain)))

    return out

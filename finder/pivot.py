"""Cross-reference engine: convert findings into follow-up queries.

The dispatcher BFS-walks findings → pivots → new findings, bounded by a max
depth. Domain pivots are routed through `providers` so the walk never wanders
into cloud/CDN/mail infrastructure or pivots to a public suffix; SERP-derived
pivots must corroborate against the originating query so a name search doesn't
chase unrelated results that happened to rank."""
from __future__ import annotations

import re
from urllib.parse import urlparse

from .modules import Finding, Pivot
from .providers import registrable_domain, is_provider_host, is_freemail


_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
# Alphabetic tokens (Unicode), ≥2 chars — used to corroborate SERP pivots.
_TOKEN_RE = re.compile(r"[^\W\d_]{2,}", re.UNICODE)


# ── WHOIS registrar boilerplate filter ─────────────────────────────────────
# Every WHOIS record carries the *registrar's* abuse contact, not the domain
# owner's. Drop these before they become pivot queries.
_REGISTRAR_HOSTS: frozenset[str] = frozenset({
    "godaddy.com", "namecheap.com", "publicdomainregistry.com",
    "cscglobal.com", "markmonitor.com", "networksolutions.com",
    "register.com", "name.com", "dnsimple.com", "gandi.net",
    "hover.com", "dynadot.com", "porkbun.com", "ovh.com", "ovh.net",
    "ionos.com", "1and1.com", "enom.com", "tucows.com",
    "web.com", "hostinger.com", "bluehost.com", "siteground.com",
    "namesilo.com", "domain.com", "nominalia.com", "ascio.com",
    "key-systems.net", "openprovider.com", "internetbs.net",
    "registrar-servers.com", "europeanregistry.com",
    "wildwestdomains.com", "fastdomain.com", "registrar.com",
    "abuse.godaddy.com",
})
_BORING_LOCAL_RE = re.compile(
    r"^(?:"
    r"abuse|domainabuse|abuse[-_.]?contact|abuse[-_.]?tracker|"
    r"domains?|domain[._-]?operations|domainadmin|domain[._-]?admin|"
    r"hostmaster|postmaster|noc|webmaster|administrator|"
    r"whoisprivacy|registrar|registry|dns|"
    r"copyright|dmca|takedown"
    r")$", re.IGNORECASE,
)


def _is_registrar_noise(email: str) -> bool:
    """Boilerplate WHOIS abuse contact? True → don't pivot on it."""
    e = email.strip().lower()
    if "@" not in e:
        return False
    local, host = e.split("@", 1)
    host = host.rstrip(".")
    if host in _REGISTRAR_HOSTS:
        return True
    if _BORING_LOCAL_RE.match(local):
        return True
    return False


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


def _domain_pivot(host: str) -> Pivot | None:
    """Registrable-domain pivot with infra suppression. Returns None for
    cloud/CDN/mail infrastructure so the BFS stays on the subject."""
    host = (host or "").strip().rstrip(".").lower()
    if not host or "." not in host or is_provider_host(host):
        return None
    reg = registrable_domain(host)
    if not reg or is_provider_host(reg):
        return None
    return Pivot("domain", reg)


def _exact_host_pivot(host: str) -> Pivot | None:
    """Pivot to the exact host (subdomains / CNAME / NS), infra-suppressed."""
    host = (host or "").strip().rstrip(".").lower()
    if not host or "." not in host or is_provider_host(host):
        return None
    return Pivot("domain", host)


def _subject_tokens(subject: str | None) -> set[str]:
    """Alphabetic tokens of the originating query, for SERP corroboration."""
    if not subject:
        return set()
    return {m.group(0).lower() for m in _TOKEN_RE.finditer(subject)}


def extract_pivots(f: Finding, subject: str | None = None) -> list[Pivot]:
    """Return new (kind, value) queries the finding suggests.

    `subject` is the query that produced this finding; when set, SERP-derived
    pivots (search_result) must share a token with it, so the BFS doesn't
    chase unrelated emails/domains that merely appeared in a snippet."""
    out: list[Pivot] = list(f.pivots)  # modules may pre-populate

    kind = f.kind
    val = (f.value or "").strip()

    # DNS records → pivot to the resolved target
    if kind in ("a", "aaaa"):
        if val:
            out.append(Pivot("ip", val))
    elif kind in ("ns", "cname"):
        # Resolve the exact host. Do NOT recurse into the parent — NS/CNAME
        # usually point at upstream infrastructure whose subdomain map isn't
        # relevant to the subject (and provider hosts are dropped outright).
        p = _exact_host_pivot(val.rstrip("."))
        if p:
            out.append(p)
    elif kind == "mx":
        parts = val.split()
        host = (parts[-1] if parts else val).rstrip(".")
        p = _exact_host_pivot(host)
        if p:
            out.append(p)
        # MX hosts often live on the subject's registrable domain, so the
        # parent IS useful — unless it's a mail provider (gmail/o365/…).
        d = _domain_pivot(host)
        if d and (p is None or d.value != p.value):
            out.append(d)
    elif kind == "rdns":
        d = _domain_pivot(val.rstrip("."))
        if d:
            out.append(d)
    elif kind in ("subdomain", "passive_dns"):
        p = _exact_host_pivot(val.rstrip("."))
        if p:
            out.append(p)
    elif kind == "profile":
        for entry in f.detail.get("urls") or []:
            u = entry.get("value") if isinstance(entry, dict) else entry
            d = _domain_pivot(_url_host(u or "") or "")
            if d:
                out.append(d)
        for acc in f.detail.get("accounts") or []:
            if isinstance(acc, dict):
                uname = acc.get("username") or acc.get("display")
                if uname:
                    out.append(Pivot("username", str(uname)))
    elif kind == "whois":
        emails = f.detail.get("emails") or []
        if isinstance(emails, str):
            emails = [emails]
        for e in emails or []:
            if not isinstance(e, str):
                continue
            cleaned = e.strip()
            if not _EMAIL_RE.fullmatch(cleaned):
                continue
            if _is_registrar_noise(cleaned):
                continue
            out.append(Pivot("email", cleaned))
    elif kind == "search_result":
        tokens = _subject_tokens(subject)
        blob = " ".join([
            str(f.detail.get("title") or ""),
            str(f.detail.get("snippet") or ""),
        ])
        for m in _EMAIL_RE.findall(blob):
            if _is_registrar_noise(m):
                continue
            local = m.split("@", 1)[0].lower()
            # Corroboration: the local-part must share a subject token, else
            # it's an unrelated address that happened to be in the snippet.
            if tokens and not any(t in local for t in tokens):
                continue
            out.append(Pivot("email", m))
        d = _domain_pivot(_url_host(f.detail.get("url") or "") or "")
        if d:
            label = d.value.split(".", 1)[0].lower()
            # The result domain must relate to the subject; otherwise a name
            # search pivots into every news site that ranked for the name.
            if not tokens or any(t in label or label in t for t in tokens):
                out.append(d)
    elif kind == "account":
        bio = " ".join(str(v) for v in [
            f.detail.get("bio"), f.detail.get("name"),
            f.detail.get("website"), f.detail.get("location"),
        ] if v)
        for m in _EMAIL_RE.findall(bio):
            if _is_registrar_noise(m):
                continue
            out.append(Pivot("email", m))
        d = _domain_pivot(_url_host(f.detail.get("website") or "") or "")
        if d:
            out.append(d)
    elif kind == "email_parts":
        local = f.detail.get("local")
        domain = f.detail.get("domain")
        # Weak-pivot tiering: only treat the local-part as a username, and the
        # domain as worth enumerating, when it ISN'T a freemail provider.
        # `jsmith@gmail.com` is a weak handle; `jsmith@acmecorp.com` likely IS
        # their corporate username.
        if domain and not is_freemail(str(domain)):
            if local:
                out.append(Pivot("username", str(local)))
            d = _domain_pivot(str(domain))
            if d:
                out.append(d)

    return out

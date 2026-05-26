"""Provider / infrastructure knowledge for the pivot engine.

Two jobs:

1. `registrable_domain` — resolve a host to its registrable domain using the
   Public Suffix List, so `foo.bbc.co.uk` → `bbc.co.uk` (not `co.uk`) and
   `john.github.io` → `john.github.io` (github.io is a public suffix).

2. Denylists — `is_provider_host` flags cloud/CDN/mail/DNS infrastructure so
   the BFS doesn't wander into a provider's network or mis-attribute its
   subdomains to the subject; `is_freemail` flags consumer mail providers so a
   throwaway address's local-part isn't treated as a high-value username.
"""
from __future__ import annotations

from publicsuffix2 import get_sld


def registrable_domain(host: str) -> str | None:
    """Registrable ("eTLD+1") domain via the Public Suffix List, or None for
    bare labels / inputs with no registrable part."""
    host = (host or "").strip().rstrip(".").lower()
    if not host or "." not in host:
        return None
    return get_sld(host)


# Apex domains of cloud / CDN / mail / DNS-parking infrastructure. A pivot to
# any host at or under one of these is suppressed: it's never the subject, and
# enumerating it (crt.sh on amazonaws.com, etc.) is pure noise. Deliberately
# EXCLUDES per-user site builders (github.io, netlify.app, vercel.app,
# wordpress.com…) — those subdomains often *are* the subject.
PROVIDER_SUFFIXES: frozenset[str] = frozenset({
    # cloud compute / object storage
    "amazonaws.com", "amazonses.com", "herokuapp.com", "herokudns.com",
    "azurewebsites.net", "azureedge.net", "windows.net", "cloudapp.net",
    "trafficmanager.net",
    # CDN / edge
    "cloudfront.net", "cloudflare.com", "cloudflare.net", "cloudflaressl.com",
    "akamai.net", "akamaiedge.net", "akamaitechnologies.com",
    "edgekey.net", "edgesuite.net", "fastly.net", "fastlylb.net",
    "llnwd.net", "cdn77.org",
    # google infra / mail
    "googleusercontent.com", "googleapis.com", "gstatic.com", "1e100.net",
    "google.com", "googlemail.com",
    # microsoft mail
    "outlook.com", "office365.com", "protection.outlook.com",
    # third-party mail gateways
    "pphosted.com", "mimecast.com", "messagelabs.com",
    "mailgun.org", "sendgrid.net",
    # registrar / DNS / domain-parking infra
    "secureserver.net", "domaincontrol.com", "registrar-servers.com",
    "sedoparking.com", "bodis.com",
})


def is_provider_host(host: str) -> bool:
    """True if `host` is at or under a known infrastructure apex."""
    h = (host or "").strip().rstrip(".").lower()
    if not h:
        return False
    return any(h == s or h.endswith("." + s) for s in PROVIDER_SUFFIXES)


# Consumer mail providers. The local-part of one of these is a weak username
# signal, so we don't fan a full social-site sweep out from it.
FREEMAIL_DOMAINS: frozenset[str] = frozenset({
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk",
    "outlook.com", "hotmail.com", "live.com", "msn.com",
    "icloud.com", "me.com", "mac.com",
    "protonmail.com", "proton.me", "pm.me",
    "fastmail.com", "fastmail.fm",
    "yandex.com", "yandex.ru", "ya.ru",
    "mail.ru", "tutanota.com", "tutamail.com",
    "aol.com", "gmx.com", "gmx.net", "gmx.de",
    "duck.com", "users.noreply.github.com", "noreply.github.com",
})


def is_freemail(domain: str) -> bool:
    """True for consumer mail providers (and GitHub noreply addresses)."""
    d = (domain or "").strip().rstrip(".").lower()
    if not d:
        return False
    return d in FREEMAIL_DOMAINS or d.endswith(".noreply.github.com")

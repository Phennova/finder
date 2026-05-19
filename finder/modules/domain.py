"""Domain OSINT: WHOIS, A/AAAA/NS/MX/TXT records, crt.sh certificate
transparency (subdomain enumeration), HTTP headers, passive DNS."""
from __future__ import annotations

import re
from typing import Any

import httpx

from ..config import Config
from ..privacy import doh_resolve
from . import Finding

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}$"
)


def _is_domain(query: str) -> bool:
    q = query.strip().lower()
    return bool(_DOMAIN_RE.match(q))


async def _records(client: httpx.AsyncClient, cfg: Config, domain: str) -> list[Finding]:
    out: list[Finding] = []
    for rrtype in ("A", "AAAA", "NS", "MX", "TXT", "CNAME", "SOA"):
        for answer in await doh_resolve(client, cfg, domain, rrtype):
            out.append(Finding(
                source=f"dns-{rrtype.lower()}",
                kind=rrtype.lower(),
                value=answer,
                confidence="high",
            ))
    return out


async def _crt_sh(client: httpx.AsyncClient, domain: str) -> list[Finding]:
    """Certificate transparency via crt.sh — yields subdomains + cert metadata."""
    try:
        r = await client.get(
            "https://crt.sh/",
            params={"q": f"%.{domain}", "output": "json"},
            timeout=30.0,
        )
        if r.status_code != 200:
            return []
        data = r.json()
    except Exception:
        return []
    seen: set[str] = set()
    out: list[Finding] = []
    CAP = 200  # crt.sh dumps can hit 50k+ for popular domains
    for entry in data:
        name_value = entry.get("name_value", "")
        for sub in name_value.split("\n"):
            sub = sub.strip().lower().lstrip("*.")
            if not sub or sub in seen:
                continue
            if not sub.endswith(domain):
                continue
            # Don't echo the input back as a "subdomain finding".
            if sub == domain:
                continue
            seen.add(sub)
            out.append(Finding(
                source="crt.sh",
                kind="subdomain",
                value=sub,
                detail={
                    "issuer": entry.get("issuer_name"),
                    "not_before": entry.get("not_before"),
                    "not_after": entry.get("not_after"),
                },
                confidence="high",
            ))
            if len(out) >= CAP:
                return out
    return out


async def _subfinder_passive(
    client: httpx.AsyncClient, domain: str,
) -> list[Finding]:
    """Passive subdomain sources beyond crt.sh."""
    out: list[Finding] = []
    seen: set[str] = set()

    # hackertarget hostsearch
    try:
        r = await client.get(
            "https://api.hackertarget.com/hostsearch/",
            params={"q": domain},
            timeout=20.0,
        )
        if r.status_code == 200 and "error" not in r.text.lower():
            for line in r.text.splitlines():
                if "," not in line:
                    continue
                host, _, ip = line.partition(",")
                host = host.strip().lower()
                if (host and host not in seen and host.endswith(domain)
                        and host != domain):
                    seen.add(host)
                    out.append(Finding(
                        source="hackertarget",
                        kind="subdomain",
                        value=host,
                        detail={"ip": ip.strip()},
                        confidence="medium",
                    ))
    except Exception:
        pass

    # AlienVault OTX
    try:
        r = await client.get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            timeout=20.0,
        )
        if r.status_code == 200:
            data = r.json()
            for rec in data.get("passive_dns", []):
                host = (rec.get("hostname") or "").strip().lower()
                if host and host not in seen and host.endswith(domain):
                    seen.add(host)
                    out.append(Finding(
                        source="otx",
                        kind="passive_dns",
                        value=host,
                        detail={"address": rec.get("address"),
                                "record_type": rec.get("record_type"),
                                "first": rec.get("first"),
                                "last": rec.get("last")},
                        confidence="medium",
                    ))
    except Exception:
        pass

    return out


async def _whois(domain: str) -> list[Finding]:
    try:
        import whois  # python-whois
        w = whois.whois(domain)
    except Exception:
        return []
    fields = {
        "registrar": getattr(w, "registrar", None),
        "creation_date": str(getattr(w, "creation_date", None)),
        "expiration_date": str(getattr(w, "expiration_date", None)),
        "name_servers": getattr(w, "name_servers", None),
        "emails": getattr(w, "emails", None),
        "org": getattr(w, "org", None),
        "country": getattr(w, "country", None),
    }
    return [Finding(
        source="whois",
        kind="whois",
        value=str(fields.get("registrar") or domain),
        detail=fields,
        confidence="high",
    )]


async def _headers(client: httpx.AsyncClient, domain: str) -> list[Finding]:
    out: list[Finding] = []
    for scheme in ("https", "http"):
        try:
            r = await client.get(
                f"{scheme}://{domain}",
                timeout=12.0,
                follow_redirects=False,
            )
            hdrs: dict[str, Any] = dict(r.headers)
            out.append(Finding(
                source=f"http-{scheme}",
                kind="headers",
                value=f"HTTP {r.status_code}",
                detail=hdrs,
                confidence="high",
            ))
        except Exception:
            continue
    return out


async def run(query: str, client: httpx.AsyncClient, cfg: Config) -> list[Finding]:
    if not _is_domain(query):
        return []
    domain = query.strip().lower()
    results: list[Finding] = []
    if cfg.is_enabled("dns"):
        results += await _records(client, cfg, domain)
    if cfg.is_enabled("whois"):
        results += await _whois(domain)
    if cfg.is_enabled("crtsh"):
        results += await _crt_sh(client, domain)
    if cfg.is_enabled("subfinder"):
        results += await _subfinder_passive(client, domain)
    if cfg.is_enabled("headers"):
        results += await _headers(client, domain)
    return results

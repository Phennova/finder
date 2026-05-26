"""IP-address-centric OSINT: geolocation, reverse DNS, IP block (RDAP),
related IPs via passive DNS, HTTP server headers."""
from __future__ import annotations

import ipaddress
from typing import Any

import httpx

from ..config import Config
from ..privacy import doh_resolve
from . import Finding


def _is_ip(query: str) -> bool:
    try:
        ipaddress.ip_address(query.strip())
        return True
    except ValueError:
        return False


async def _geo(client: httpx.AsyncClient, ip: str) -> list[Finding]:
    """ip-api.com — free, no key, rate-limited. Returns a single geo Finding."""
    try:
        r = await client.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,country,countryCode,regionName,city,zip,"
                              "lat,lon,timezone,isp,org,as,asname,reverse,query"},
        )
        if r.status_code != 200:
            return []
        data = r.json()
        if data.get("status") != "success":
            return []
        return [Finding(
            source="ip-api.com",
            kind="geolocation",
            value=f"{data.get('city','?')}, {data.get('regionName','?')}, "
                  f"{data.get('country','?')}",
            detail=data,
            confidence="medium",
        )]
    except Exception:
        return []


async def _rdap(client: httpx.AsyncClient, ip: str) -> list[Finding]:
    """RDAP / IP block & network ownership (ARIN/RIPE/etc.)."""
    try:
        r = await client.get(f"https://rdap.org/ip/{ip}")
        if r.status_code != 200:
            return []
        data = r.json()
        findings: list[Finding] = []
        cidr_list = []
        for c in data.get("cidr0_cidrs", []) or []:
            prefix = c.get("v4prefix") or c.get("v6prefix")
            length = c.get("length")
            if prefix and length is not None:
                cidr_list.append(f"{prefix}/{length}")
        # Some RDAP servers use "startAddress"/"endAddress" instead.
        if not cidr_list and data.get("startAddress") and data.get("endAddress"):
            cidr_list.append(f"{data['startAddress']}-{data['endAddress']}")
        for cidr in cidr_list:
            findings.append(Finding(
                source="RDAP",
                kind="ip_block",
                value=cidr,
                detail={"name": data.get("name"), "handle": data.get("handle")},
                confidence="high",
            ))
        if data.get("name") or data.get("handle"):
            findings.append(Finding(
                source="RDAP",
                kind="netowner",
                value=str(data.get("name") or data.get("handle")),
                detail={"country": data.get("country")},
                confidence="high",
            ))
        return findings
    except Exception:
        return []


async def _reverse_dns(client: httpx.AsyncClient, cfg: Config, ip: str) -> list[Finding]:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv4Address):
        arpa = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    else:
        arpa = addr.reverse_pointer
    answers = await doh_resolve(client, cfg, arpa, "PTR")
    return [
        Finding(source="reverse-dns", kind="rdns", value=a.rstrip("."),
                confidence="high")
        for a in answers
    ]


async def _passive_dns_hackertarget(
    client: httpx.AsyncClient, ip: str,
) -> list[Finding]:
    """hackertarget.com's reverse IP lookup — free, no key, ~50/day."""
    try:
        r = await client.get(
            "https://api.hackertarget.com/reverseiplookup/",
            params={"q": ip},
        )
        if r.status_code != 200 or "error" in r.text.lower():
            return []
        out: list[Finding] = []
        # Shared IPs (public resolvers, CDN edges) reverse-resolve to thousands
        # of unrelated hosts. Cap like crt.sh so one IP can't flood the results
        # and blow up the BFS.
        CAP = 100
        for line in r.text.splitlines():
            line = line.strip()
            if not line or line.startswith("API count"):
                continue
            out.append(Finding(
                source="hackertarget",
                kind="passive_dns",
                value=line,
                detail={"ip": ip},
                confidence="medium",
            ))
            if len(out) >= CAP:
                break
        return out
    except Exception:
        return []


async def _shodan_internetdb(client: httpx.AsyncClient, ip: str) -> list[Finding]:
    """Free Shodan summary endpoint (no API key needed).
    Returns open ports, CPEs, hostnames, vulns, and tags for an IP.
    https://internetdb.shodan.io/<ip>"""
    try:
        r = await client.get(f"https://internetdb.shodan.io/{ip}", timeout=10.0)
    except Exception:
        return []
    if r.status_code != 200:
        return []
    try:
        data = r.json()
    except Exception:
        return []
    out: list[Finding] = []
    ports = data.get("ports") or []
    if ports:
        out.append(Finding(
            source="shodan", kind="ports",
            value=", ".join(str(p) for p in sorted(ports)),
            detail={"ports": sorted(ports), "ip": ip},
            confidence="high",
        ))
    cpes = data.get("cpes") or []
    if cpes:
        out.append(Finding(
            source="shodan", kind="services",
            value=f"{len(cpes)} CPE entries",
            detail={"cpes": cpes, "ip": ip},
            confidence="high",
        ))
    vulns = data.get("vulns") or []
    if vulns:
        out.append(Finding(
            source="shodan", kind="vulns",
            value=", ".join(vulns[:6]) + ("…" if len(vulns) > 6 else ""),
            detail={"vulns": vulns, "ip": ip},
            confidence="high",
        ))
    hostnames = data.get("hostnames") or []
    seen: set[str] = set()
    for h in hostnames:
        if not h or h.lower() in seen:
            continue
        seen.add(h.lower())
        f = Finding(
            source="shodan", kind="hostname", value=h,
            detail={"ip": ip}, confidence="high",
        )
        from . import Pivot as _Pivot
        f.pivots.append(_Pivot("domain", h))
        out.append(f)
    tags = data.get("tags") or []
    if tags:
        out.append(Finding(
            source="shodan", kind="tags",
            value=", ".join(tags), detail={"tags": tags, "ip": ip},
            confidence="medium",
        ))
    return out


async def _headers(client: httpx.AsyncClient, ip: str) -> list[Finding]:
    """Grab HTTP(S) headers from the IP — server fingerprint."""
    findings: list[Finding] = []
    for scheme in ("https", "http"):
        try:
            r = await client.head(
                f"{scheme}://{ip}",
                timeout=8.0,
                follow_redirects=False,
            )
            hdrs: dict[str, Any] = dict(r.headers)
            findings.append(Finding(
                source=f"http-{scheme}",
                kind="headers",
                value=f"HTTP {r.status_code}",
                detail=hdrs,
                confidence="high",
            ))
        except Exception:
            continue
    return findings


async def run(query: str, client: httpx.AsyncClient, cfg: Config) -> list[Finding]:
    if not _is_ip(query):
        return []
    ip = query.strip()
    results: list[Finding] = []

    if cfg.is_enabled("geo"):
        results += await _geo(client, ip)
    if cfg.is_enabled("rdap"):
        results += await _rdap(client, ip)
    if cfg.is_enabled("dns"):
        results += await _reverse_dns(client, cfg, ip)
    if cfg.is_enabled("passive_dns"):
        results += await _passive_dns_hackertarget(client, ip)
    if cfg.is_enabled("devices"):
        # Same toggle as the GitHub/PGP probes — both are part of the
        # "device fingerprint" chain the user opted into.
        results += await _shodan_internetdb(client, ip)
    if cfg.is_enabled("headers"):
        results += await _headers(client, ip)
    return results
